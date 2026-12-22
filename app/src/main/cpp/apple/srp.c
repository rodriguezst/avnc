// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal.h"
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <stdlib.h>
#include <strings.h>

// Direct SRP negotiates SASL options during login. After the final proof
// Apple's RFB SecurityResult and separate stream negotiation follow.
enum { DIGEST = 1, REPLAY = 2, CIPHER = 4, KDF = 8 };
static const struct {
    const char *name;
    unsigned flag;
} srpOptions[] = {
    {"mda=SHA-512", DIGEST},
    {"replay_detection", REPLAY},
    {"conf+int=ChaCha20-Poly1305", CIPHER},
    {"kdf=SALTED-SHA512-PBKDF2", KDF},
};

typedef struct {
    const uint8_t *p;
    size_t n;
} Bytes;

static Bytes take(Bytes *r, size_t n) {
    if (!r->p || n > r->n) {
        *r = (Bytes){NULL, 0};
        return *r;
    }
    Bytes b = {r->p, n};
    r->p += n;
    r->n -= n;
    return b;
}

static Bytes field(Bytes *r, int width) {
    Bytes len = take(r, width);
    if (!len.p) return len;
    return take(r, width == 1 ? *len.p : get16(len.p));
}

static Bytes receive(rfbClient *c, uint8_t *buf, int rsa, int challenge) {
    Bytes invalid = {NULL, 0};
    if (!ReadFromRFBServer(c, (char *)buf, 4)) {
        rfbClientErr("Apple: SRP missing message header\n");
        return invalid;
    }
    uint32_t len = get32(buf);
    if (len == 1) {
        rfbClientErr("Apple: SRP server returned a rejection\n");
        return invalid;
    }
    if (len < 5 || len >= 0x8000) {
        rfbClientErr("Apple: SRP invalid outer message length\n");
        return invalid;
    }
    if (!ReadFromRFBServer(c, (char *)buf, len)) return invalid;
    if (rsa) {
        // RSA1 replies wrap the ordinary SRP buffer in a numbered section.
        if (len < 10 || get16(buf + 4) != len - 6 ||
            (challenge && get32(buf) != 2)) {
            rfbClientErr("Apple: invalid RSA+SRP section header\n");
            return invalid;
        }
        buf += 6;
        len -= 6;
    }
    if (get32(buf) != len - 4) {
        rfbClientErr("Apple: SRP incomplete or invalid inner message\n");
        return invalid;
    }
    return (Bytes){buf + 4, len - 4};
}

// Type 33 subtype 2 uses RSA1 envelopes for both client messages. The
// identity uses a 640-byte slot. The proof has a 384-byte reserved tail.
static void rsaHeader(uint8_t *buf, size_t payload, size_t section) {
    put32(buf, 10 + payload);
    memcpy(buf + 4, "\x01\x00" "RSA1" "\x00\x02", 8);
    put16(buf + 12, section);
}

static int sendIdentity(rfbClient *c, uint8_t *buf, EVP_PKEY *rsa, size_t n) {
    if (!rsa) {
        buf[0] = APPLE_SRP;
        put32(buf + 1, n);
        return WriteToRFBServer(c, (char *)buf, n + 5);
    }
    uint8_t packet[654] = {0};
    size_t size = EVP_PKEY_size(rsa);
    if (size < n + 11 || size > sizeof(packet) - 14) return FALSE;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(rsa, NULL);
    int ok = ctx && EVP_PKEY_encrypt_init(ctx) > 0 &&
             EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0 &&
             EVP_PKEY_encrypt(ctx, packet + 14, &size, buf + 5, n) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return FALSE;
    rsaHeader(packet, 640, size);
    return WriteToRFBServer(c, (char *)packet, sizeof(packet));
}

static int sendEvidence(rfbClient *c, uint8_t *buf, size_t n, int rsa) {
    size_t size;
    if (rsa) {
        rsaHeader(buf, n + 4 + 384, n + 4);
        put32(buf + 14, n);
        memset(buf + 18 + n, 0, 384);
        size = 18 + n + 384;
    } else {
        put32(buf, n + 4);
        put32(buf + 4, n);
        size = n + 8;
    }
    return WriteToRFBServer(c, (char *)buf, size);
}

static int hash512(uint8_t out[64], const Bytes *parts, size_t count) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha512(), NULL);
    for (size_t i = 0; ok && i < count; ++i)
        ok = EVP_DigestUpdate(ctx, parts[i].p, parts[i].n);
    ok = ok && EVP_DigestFinal_ex(ctx, out, NULL);
    EVP_MD_CTX_free(ctx);
    return ok;
}

#define BYTES(a) ((Bytes){(const uint8_t *)(a), sizeof(a)})
#define HASH(out, ...) hash512(out, (Bytes[]){__VA_ARGS__}, sizeof((Bytes[]){__VA_ARGS__}) / sizeof(Bytes))

// RFC 5054. The two larger groups reuse RFC 3526 primes, with generator 5.
static int trustedGroup(BIGNUM *N, BIGNUM *g, Bytes prime, Bytes generator) {
    static const char group2048[] =
        "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
        "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
        "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
        "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
        "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
        "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
        "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
        "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";
    if (!generator.n || generator.n > prime.n || prime.n > 512) return 0;
    switch (prime.n) {
        case 256: if (!BN_hex2bn(&N, group2048)) return 0; break;
        case 384: if (!BN_get_rfc3526_prime_3072(N)) return 0; break;
        case 512: if (!BN_get_rfc3526_prime_4096(N)) return 0; break;
        default: return 0;
    }
    uint8_t expected[512];
    return BN_bn2bin(N, expected) == (int)prime.n && !memcmp(expected, prime.p, prime.n) &&
           BN_bin2bn(generator.p, generator.n, g) &&
           BN_is_word(g, prime.n == 256 ? 2 : 5);
}

typedef struct {
    uint8_t A[512], proof[64], expected[64], key[32];
} Evidence;

static int prove(Bytes prime, Bytes generator, Bytes salt, Bytes pub, int rounds,
                 const char *password, Evidence *e) {
    uint8_t paddedG[512], paddedB[512], xorHash[64], empty[64], temp[64];
    struct {
        uint8_t stretched[128], x[64], shared[512], K[64];
    } secret;
    int ok = 0, n = prime.n;
    BN_CTX *ctx = BN_CTX_new();
    if (!ctx) return 0;
    BN_CTX_start(ctx);
    BIGNUM *N = BN_CTX_get(ctx), *g = BN_CTX_get(ctx), *B = BN_CTX_get(ctx);
    BIGNUM *a = BN_CTX_get(ctx), *A = BN_CTX_get(ctx), *x = BN_CTX_get(ctx);
    BIGNUM *k = BN_CTX_get(ctx), *u = BN_CTX_get(ctx), *base = BN_CTX_get(ctx);
    BIGNUM *exp = BN_CTX_get(ctx), *S = BN_CTX_get(ctx);
    if (!S || !trustedGroup(N, g, prime, generator) || !pub.n || pub.n > prime.n ||
        !BN_bin2bn(pub.p, pub.n, B) || BN_is_zero(B) || BN_cmp(B, N) >= 0 ||
        !BN_rand(a, 512, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) ||
        !BN_mod_exp_mont_consttime(A, g, a, N, ctx, NULL) || BN_is_zero(A) ||
        BN_bn2binpad(A, e->A, n) != n || BN_bn2binpad(g, paddedG, n) != n ||
        BN_bn2binpad(B, paddedB, n) != n) goto done;

    Bytes G = {paddedG, n}, client = {e->A, n}, server = {paddedB, n};
    // Apple uses an empty identity for both x and M1.
    if (!PKCS5_PBKDF2_HMAC(password, -1, salt.p, salt.n, rounds, EVP_sha512(),
                           sizeof(secret.stretched), secret.stretched) ||
        !HASH(secret.x, ((Bytes){(const uint8_t *)":", 1}), BYTES(secret.stretched)) ||
        !HASH(secret.x, salt, BYTES(secret.x)) || !BN_bin2bn(secret.x, 64, x) ||
        !HASH(temp, prime, G) || !BN_bin2bn(temp, 64, k) ||
        !HASH(temp, client, server) || !BN_bin2bn(temp, 64, u) || BN_is_zero(u)) goto done;

    // S = (B - k*g^x)^(a + u*x) mod N
    if (!BN_mod_exp_mont_consttime(base, g, x, N, ctx, NULL) ||
        !BN_mod_mul(base, k, base, N, ctx) || !BN_mod_sub(base, B, base, N, ctx) ||
        BN_is_zero(base) || !BN_mul(exp, u, x, ctx) || !BN_add(exp, exp, a) ||
        !BN_mod_exp_mont_consttime(S, base, exp, N, ctx, NULL) ||
        BN_bn2binpad(S, secret.shared, n) != n ||
        !HASH(secret.K, ((Bytes){secret.shared, n})) ||
        !HASH(xorHash, prime) || !HASH(temp, G) || !hash512(empty, NULL, 0)) goto done;
    for (int i = 0; i < 64; ++i) xorHash[i] ^= temp[i];
    ok = HASH(e->proof, BYTES(xorHash), BYTES(empty), salt, client, server, BYTES(secret.K)) &&
         HASH(e->expected, client, BYTES(e->proof), BYTES(secret.K)) &&
         EVP_Digest(secret.K, 64, e->key, NULL, EVP_sha256(), NULL);
done:
    OPENSSL_cleanse(&secret, sizeof(secret));
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

// Accept only a complete known Apple profile. Preserve wire spelling and
// ordering after validation. A partial replay/cipher offer cannot be honored.
static unsigned parseOptions(Bytes options) {
    unsigned flags = 0;
    while (options.n) {
        const uint8_t *end = memchr(options.p, ',', options.n);
        size_t len = end ? (size_t)(end - options.p) : options.n;
        if (!len || (end && len + 1 == options.n)) return 0;
        unsigned flag = 0;
        for (size_t i = 0; i < sizeof(srpOptions) / sizeof(srpOptions[0]); ++i) {
            if (len == strlen(srpOptions[i].name) &&
                !strncasecmp((const char *)options.p, srpOptions[i].name, len)) {
                flag = srpOptions[i].flag;
                break;
            }
        }
        if (!flag || (flags & flag)) return 0;
        flags |= flag;
        take(&options, len + !!end);
    }
    unsigned protection = flags & (REPLAY | CIPHER);
    if (!(flags & DIGEST) || (protection && protection != (REPLAY | CIPHER))) return 0;
    return flags;
}

rfbBool appleSRP(rfbClient *c, EVP_PKEY *rsa, const char *user, const char *password, uint8_t key[16]) {
    size_t len = strlen(user);
    if (len > 0x7fff - 11) return FALSE;
    uint8_t *buf = calloc(1, 0x8000 + 4);
    if (!buf) return FALSE;
    const char *stage = "sending initial request";
    Evidence e;
    rfbBool ok = FALSE;
    // Both subtypes use the same length-wrapped identity. Empty fields
    // are zeroed by calloc. Only direct SRP sends the identity in clear.
    put32(buf + 5, len + 7);
    put16(buf + 11, len);
    memcpy(buf + 13, user, len);
    if (!sendIdentity(c, buf, rsa, len + 11)) goto done;

    stage = "reading challenge";
    Bytes r = receive(c, buf, rsa != NULL, 1);
    Bytes step = take(&r, 1), prime = field(&r, 2), generator = field(&r, 2);
    Bytes salt = field(&r, 1), pub = field(&r, 2), iterations = take(&r, 8);
    Bytes options = field(&r, 2);
    if (!r.p || r.n) goto done;
    unsigned offered = parseOptions(options);
    stage = "validating challenge and options";
    if (*step.p > 1 || !salt.n || !offered || get32(iterations.p) != 0) goto done;
    uint32_t rounds = get32(iterations.p + 4);
    if (!rounds || rounds > 1000000) goto done;
    stage = "validating group and computing proof";
    if (!prove(prime, generator, salt, pub, rounds, password, &e)) goto done;

    stage = "sending proof";
    // A short server public value can place options inside the output
    // prefix. Move them first, before reusing the challenge storage.
    uint8_t *fields = buf + (rsa ? 18 : 8);
    uint8_t *p = fields;
    memmove(p + 2 + prime.n + 1 + 64 + 2, options.p, options.n);
    put16(p, prime.n);
    memcpy(p + 2, e.A, prime.n);
    p += 2 + prime.n;
    *p++ = 64;
    memcpy(p, e.proof, 64);
    p += 64;
    put16(p, options.n);
    p += 2 + options.n;
    *p++ = 16;
    size_t body = p + 16 - fields;
    if (RAND_bytes(p, 16) != 1 || !sendEvidence(c, buf, body, rsa != NULL)) goto done;

    stage = "reading confirmation";
    r = receive(c, buf, rsa != NULL, 0);
    Bytes proof = field(&r, 1), iv = field(&r, 1), selected = field(&r, 2);
    Bytes maxBuffer = take(&r, 4);
    if (!r.p || r.n || proof.n != 64) goto done;
    stage = "verifying server proof";
    if (CRYPTO_memcmp(proof.p, e.expected, 64)) goto done;
    stage = "checking confirmation options";
    // Apple normally returns an empty string and zero here. Never treat
    // a request for SASL-framed application data as ordinary RFB.
    if (get32(maxBuffer.p) || (selected.n && parseOptions(selected) != offered) ||
        ((offered & REPLAY) && iv.n != 16)) goto done;
    memcpy(key, e.key, 16);
    ok = TRUE;
done:
    if (!ok) {
        int error = errno;
        rfbClientErr("Apple: SRP failed while %s\n", stage);
        errno = error;
    }
    OPENSSL_cleanse(&e, sizeof(e));
    OPENSSL_cleanse(buf, 0x8000 + 4);
    free(buf);
    return ok;
}
