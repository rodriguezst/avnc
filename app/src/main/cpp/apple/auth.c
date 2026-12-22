// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal.h"
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdlib.h>

// LibVNCClient keeps the allowed wire types. Store the additional profile
// policy per client so simultaneous connections cannot affect one another.
typedef struct {
    int preferAccount;
    int requireTLS;
    int rsaSrp;
    int requireSession;
} SecurityPolicy;

static char policyTag;
static SecurityPolicy automatic, account = {.preferAccount = 1},
    tls = {.requireTLS = 1}, rsaSrp = {.rsaSrp = 1},
    encrypted = {.requireSession = 1}, encryptedRsaSrp = {.rsaSrp = 1, .requireSession = 1};

static const SecurityPolicy *policy(rfbClient *c) {
    const SecurityPolicy *value = rfbClientGetClientData(c, &policyTag);
    return value ? value : &automatic;
}

rfbBool appleRequireSession(rfbClient *c) {
    return policy(c)->requireSession;
}

rfbBool avncRequireTLS(rfbClient *c) {
    return policy(c)->requireTLS;
}

rfbBool avncConfigureSecurity(rfbClient *c, int type, rfbBool preferAccount) {
    SecurityPolicy *selected = &automatic;
    uint32_t schemes[] = {(uint32_t)type, rfbTLS};
    switch (type) {
        case 0:
            if (preferAccount) selected = &account;
            break;
        case AVNC_REQUIRE_TLS:
            selected = &tls;
            schemes[0] = rfbVeNCrypt;
            break;
        case AVNC_RSA_SRP:
        case AVNC_FULL_RSA_SRP:
            selected = type == AVNC_RSA_SRP ? &rsaSrp : &encryptedRsaSrp;
            schemes[0] = APPLE_MAC;
            break;
        case AVNC_FULL_SRP:
        case AVNC_FULL_MAC:
            selected = &encrypted;
            schemes[0] = type == AVNC_FULL_SRP ? APPLE_SRP : APPLE_MAC;
            break;
        default:
            if (type < 0) return FALSE;
    }
    rfbClientSetClientData(c, &policyTag, selected);
    SetClientAuthSchemes(c, type ? schemes : NULL, selected->requireTLS ? 2 : 1);
    return (!type || c->clientAuthSchemes) && policy(c) == selected;
}

rfbBool appleVersion(rfbClient *c) {
    return !c->clientAuthSchemes || c->clientAuthSchemes[0] == APPLE_MAC ||
           c->clientAuthSchemes[0] == APPLE_SRP;
}

int appleSelect(rfbClient *c, const uint8_t *types, int count) {
    if (!c->GetCredential) return 0;
    if (c->clientAuthSchemes) {
        int type = c->clientAuthSchemes[0];
        return memchr(types, type, count) ? type : 0;
    }
    // Preserve password-only profiles when standard authentication is offered.
    if (!policy(c)->preferAccount &&
        (memchr(types, rfbVncAuth, count) || memchr(types, rfbNoAuth, count) ||
         memchr(types, rfbARD, count) || memchr(types, rfbVeNCrypt, count) ||
         memchr(types, rfbTLS, count))) return 0;
    if (memchr(types, APPLE_SRP, count)) return APPLE_SRP;
    return memchr(types, APPLE_MAC, count) ? APPLE_MAC : 0;
}

static EVP_PKEY *readRSA(rfbClient *c) {
    uint8_t buf[2048];
    if (!ReadFromRFBServer(c, (char *)buf, 4)) return NULL;
    uint32_t len = get32(buf);
    if (len < 7 || len > sizeof(buf) || !ReadFromRFBServer(c, (char *)buf, len)) return NULL;
    uint32_t size = get32(buf + 2);
    if ((get16(buf) != 0x100 && get16(buf) != 1) || !size ||
        (size != len - 6 && size != len - 7)) return NULL;

    const unsigned char *p = buf + 6;
    EVP_PKEY *rsa = d2i_PUBKEY(NULL, &p, size);
    if (!rsa) {
        p = buf + 6;
        rsa = d2i_PublicKey(EVP_PKEY_RSA, NULL, &p, size);
    }
    if (!rsa || p != buf + 6 + size || EVP_PKEY_base_id(rsa) != EVP_PKEY_RSA ||
        EVP_PKEY_bits(rsa) < 2048 || EVP_PKEY_bits(rsa) > 4096 ||
        !c->VerifyServerCertificate || !c->VerifyServerCertificate(c, buf + 6, size)) {
        EVP_PKEY_free(rsa);
        return NULL;
    }
    return rsa;
}

static rfbBool macAuth(rfbClient *c, const char *user, const char *password, uint8_t key[16]) {
    const uint8_t request[] = {APPLE_MAC, 0,0,0,10, 1,0,'R','S','A','1',0,0,0,0};
    uint8_t response[4 + 138 + 512] = {0,0,0,0, 1,0,'R','S','A','1',0,1};
    uint8_t plain[128], result[4];
    int useSrp = policy(c)->rsaSrp;
    if ((!useSrp && (strlen(user) >= 64 || strlen(password) >= 64)) ||
        !WriteToRFBServer(c, (const char *)request, sizeof(request))) return FALSE;

    EVP_PKEY *rsa = readRSA(c);
    if (!rsa) return FALSE;
    if (useSrp) {
        rfbBool resultOk = appleSRP(c, rsa, user, password, key);
        EVP_PKEY_free(rsa);
        return resultOk;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(rsa, NULL);
    size_t size = 512;
    rfbBool ok = FALSE;
    if (!ctx || RAND_bytes(key, 16) != 1 || RAND_bytes(plain, sizeof(plain)) != 1 ||
        EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0 ||
        EVP_PKEY_encrypt(ctx, response + 142, &size, key, 16) <= 0) goto done;

    memcpy(plain, user, strlen(user) + 1);
    memcpy(plain + 64, password, strlen(password) + 1);
    if (!appleECB(key, plain, response + 12, 128, 1)) goto done;
    // Only the wrapped key length is little endian.
    response[140] = size;
    response[141] = size >> 8;
    put32(response, 138 + size);
    // The ordinary RFB SecurityResult follows this private result.
    ok = WriteToRFBServer(c, (char *)response, 142 + size) &&
         ReadFromRFBServer(c, (char *)result, 4) && get32(result) == 0;
done:
    OPENSSL_cleanse(plain, sizeof(plain));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(rsa);
    return ok;
}

rfbBool appleAuthenticate(rfbClient *c) {
    rfbCredential *cred = c->GetCredential(c, rfbCredentialTypeUser);
    if (!cred) {
        errno = EACCES;
        return FALSE;
    }
    char *user = cred->userCredential.username, *password = cred->userCredential.password;
    uint8_t key[16];
    errno = 0;
    rfbBool ok = user && *user && password &&
        (c->authScheme == APPLE_MAC ? macAuth(c, user, password, key)
                                    : appleSRP(c, NULL, user, password, key)) &&
        appleInstall(c, key);
    OPENSSL_cleanse(key, sizeof(key));
    if (password) OPENSSL_cleanse(password, strlen(password));
    if (user) OPENSSL_cleanse(user, strlen(user));
    free(password);
    free(user);
    free(cred);
    if (!ok && errno != ETIMEDOUT) errno = EACCES;
    return ok;
}
