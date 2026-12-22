// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>

enum { CLEAR, CBC, COMCRYPTION };
enum { RECORD_MAX = 65520, CHUNK = 60 * 1024 };

typedef struct {
    // One RFB reader. All writers and key changes are serialized together.
    pthread_mutex_t writeLock;
    atomic_int failed;
    uint8_t loginKey[16], inputKey[16];
    int keyboard, pointer, required;
    atomic_int confirmed;
    atomic_int mode;
    uint64_t lastPointer;
    AppleDisplay display;
    EVP_CIPHER_CTX *tx, *rx;
    uint32_t txID, rxID;
    int loggedTx, loggedRx;
    uint8_t *incoming, *outgoing;
    size_t offset, remaining;
} Session;

static char tag;

static Session *session(rfbClient *c) {
    return rfbClientGetClientData(c, &tag);
}

rfbBool appleActive(rfbClient *c) {
    return session(c) != NULL;
}

rfbBool appleBuffered(rfbClient *c) {
    Session *s = session(c);
    return s && s->remaining;
}

rfbBool appleInstall(rfbClient *c, const uint8_t key[16]) {
    Session *s = calloc(1, sizeof(*s));
    if (!s || pthread_mutex_init(&s->writeLock, NULL)) {
        free(s);
        return FALSE;
    }
    s->required = appleRequireSession(c);
    atomic_init(&s->confirmed, 0);
    atomic_init(&s->failed, 0);
    atomic_init(&s->mode, CLEAR);
    rfbClientSetClientData(c, &tag, s);
    if (session(c) != s) {
        pthread_mutex_destroy(&s->writeLock);
        free(s);
        return FALSE;
    }
    memcpy(s->loginKey, key, 16);
    memcpy(s->inputKey, key, 16);
    return TRUE;
}

void appleCleanup(rfbClient *c) {
    Session *s = session(c);
    if (!s) return;
    EVP_CIPHER_CTX_free(s->tx);
    EVP_CIPHER_CTX_free(s->rx);
    if (s->incoming) OPENSSL_cleanse(s->incoming, RECORD_MAX);
    if (s->outgoing) OPENSSL_cleanse(s->outgoing, RECORD_MAX + 2);
    free(s->incoming);
    free(s->outgoing);
    pthread_mutex_destroy(&s->writeLock);
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
    rfbClientSetClientData(c, &tag, NULL);
}

static rfbBool fail(rfbClient *c, Session *s) {
    s->failed = 1;
    shutdown(c->sock, SHUT_RDWR);
    errno = EPROTO;
    return FALSE;
}

int avncProtection(rfbClient *c) {
    Session *s = session(c);
    if (!s) return c->tlsSession ? PROTECTION_FULL : PROTECTION_NONE;
    // The UI can query this while a writer is blocked on the socket.
    if (s->failed) return PROTECTION_NONE;
    if (s->required) return s->confirmed ? APPLE_FULL : APPLE_LOGIN;
    return s->mode ? PROTECTION_FULL :
           s->pointer ? APPLE_INPUT : s->keyboard ? APPLE_KEYBOARD : APPLE_LOGIN;
}

// Do not dispatch arbitrary RFB messages before the record channel is up.
// No pixel requests, clipboard, or user input are allowed in this phase.
static rfbBool startEncryption(rfbClient *c, Session *s) {
    const uint8_t request[] = {0x12,0, 0,1, 0,1, 0,1, 0,0,0,1};
    const uint8_t encodings[] = {2,0, 0,1, 0,0,4,0x4f}; // only EncryptionInfo (1103)
    const uint8_t toggle[] = {0x12,0, 0,2, 0,1, 0,0};
    rfbClientLog("Apple: requesting native session encryption\n");
    if (!avncRawWrite(c, (const char *)request, sizeof(request)) ||
        !avncRawWrite(c, (const char *)encodings, sizeof(encodings))) return fail(c, s);
    for (int i = 0; i < 8; ++i) {
        uint8_t h[16];
        if (!avncRawRead(c, (char *)h, 1)) break;
        if (h[0] == 0x14) {
            if (!appleStateChange(c)) return FALSE;
            continue;
        }
        if (h[0] != 0 || !avncRawRead(c, (char *)h + 1, 15)) break;
        int32_t encoding = (int32_t)get32(h + 12);
        if (get16(h + 2) != 1 || get32(h + 4) || get32(h + 8) ||
            (encoding != 1103 && encoding != -301)) {
            rfbClientErr("Apple: expected one encryption rectangle, got %u rects, encoding %d\n",
                         get16(h + 2), encoding);
            break;
        }
        if (!appleTransition(c, encoding)) return FALSE;
        // Last clear control message. All ordinary messages use writeLocked.
        if (!avncRawWrite(c, (const char *)toggle, sizeof(toggle))) break;
        return TRUE;
    }
    rfbClientErr("Apple: native session encryption unavailable\n");
    return fail(c, s);
}

rfbBool appleServerInit(rfbClient *c) {
    Session *s = session(c);
    const uint8_t *prefix = (uint8_t *)c->desktopName;
    // 0x81 does not request session selection. Never silently choose an
    // account if the server insists on that exchange (flag 0x04).
    if (c->si.nameLength < 22 || get16(prefix) || (get32(prefix + 2) & 4))
        return fail(c, s);
    const uint8_t *caps = prefix + 6;
    if (!c->si.framebufferWidth || !c->si.framebufferHeight) {
        rfbClientErr("Apple: deferred display layout unsupported\n");
        return fail(c, s);
    }
    s->pointer = (caps[2] & 0x80) != 0; // command 0x10, MSB first
    s->keyboard = (caps[2] & 1) ? 0x17 : s->pointer ? 0x10 : 0;
    if (!s->keyboard) return fail(c, s);
    if (s->required && !(caps[2] & 0x20)) {
        rfbClientErr("Apple: server does not advertise SetEncryption\n");
        return fail(c, s);
    }
    // Advertise only framebuffer updates, bells, cut text and state changes.
    if (caps[4] & 0x40) {
        uint8_t viewer[66] = {0x21, 0, 0, 62, 0, 1};
        viewer[34] = 0xb0;
        viewer[36] = 0x08;
        if (!WriteToRFBServer(c, (char *)viewer, sizeof(viewer))) return FALSE;
    }
    if (s->required && !startEncryption(c, s)) return FALSE;
    // Keep an explicit raw-only preference. Otherwise allow compression
    // before falling back to a 32 MiB raw update on a 4K display.
    if (!c->appData.encodingsString || strcmp(c->appData.encodingsString, "raw"))
        c->appData.encodingsString = "tight zrle zlib raw";
    c->si.nameLength -= 22;
    memmove(c->desktopName, prefix + 22, c->si.nameLength + 1);
    return TRUE;
}

AppleDisplay *appleDisplay(rfbClient *c) {
    Session *s = session(c);
    return s ? &s->display : NULL;
}

// An unsolicited stream transition cannot be required on reconnect.
rfbBool appleCanReconnect(rfbClient *c) {
    Session *s = session(c);
    return s && !s->failed && (!s->mode || s->required);
}

rfbBool appleECB(const uint8_t key[16], const uint8_t *in, uint8_t *out, int size, int encrypt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n, tail;
    int ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL, encrypt) &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) &&
             EVP_CipherUpdate(ctx, out, &n, in, size) && n == size &&
             EVP_CipherFinal_ex(ctx, out + n, &tail) && !tail;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// AES-CBC with a fresh, ECB-wrapped IV and PKCS#7 padding per record.
static int cbc(Session *s, uint8_t *buf, int n, int encrypt) {
    uint8_t iv[16];
    EVP_CIPHER_CTX *ctx = encrypt ? s->tx : s->rx;
    int count, tail;
    if (encrypt) {
        if (RAND_bytes(iv, 16) != 1 || !appleECB(s->loginKey, iv, buf, 16, 1)) return 0;
    } else if (!appleECB(s->loginKey, buf, iv, 16, 0)) return 0;
    buf += 16;
    if (!EVP_CipherInit_ex(ctx, EVP_aes_128_cbc(), NULL, s->loginKey, iv, encrypt) ||
        !EVP_CIPHER_CTX_set_padding(ctx, 1) ||
        !EVP_CipherUpdate(ctx, buf, &count, buf, n) ||
        !EVP_CipherFinal_ex(ctx, buf + count, &tail)) return 0;
    return count + tail;
}

// The ComCryption checksum covers the big-endian sequence number, length,
// data and reserved/padding bytes. CBC state continues across records.
static int checksum(uint32_t id, const uint8_t *buf, int n, uint8_t digest[20]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    uint8_t seq[4];
    put32(seq, id);
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) &&
             EVP_DigestUpdate(ctx, seq, 4) && EVP_DigestUpdate(ctx, buf, n) &&
             EVP_DigestFinal_ex(ctx, digest, NULL);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int wrap(Session *s, const char *data, int n) {
    uint8_t *buf = s->outgoing + 2;
    if (s->mode == CBC) {
        memcpy(buf + 16, data, n);
        int size = cbc(s, buf, n, 1);
        return size ? size + 16 : 0;
    }
    int size = (n + 22 + 15) & ~15, written;
    put16(buf, n);
    memcpy(buf + 2, data, n);
    memset(buf + 2 + n, 0, size - n - 22);
    if (s->txID == UINT32_MAX || !checksum(s->txID++, buf, size - 20, buf + size - 20) ||
        !EVP_EncryptUpdate(s->tx, buf, &written, buf, size) || written != size) return 0;
    return size;
}

static int unwrap(rfbClient *c, Session *s) {
    uint8_t *buf = s->incoming;
    if (!avncRawRead(c, (char *)buf, 2)) return 0;
    int n = get16(buf);
    if (n < 32 || n % 16 || !avncRawRead(c, (char *)buf, n)) return 0;
    if (s->mode == CBC) {
        s->offset = 16;
        s->remaining = cbc(s, buf, n - 16, 0);
    } else {
        int written;
        uint8_t digest[20];
        if (!EVP_DecryptUpdate(s->rx, buf, &written, buf, n) || written != n ||
            s->rxID == UINT32_MAX) return 0;
        // The first received record can be numbered 0..7. Once synchronized,
        // require exactly the next number, including across socket reads.
        uint32_t last = (s->required || s->rxID) ? s->rxID : 7;
        for (;;) {
            if (!checksum(s->rxID, buf, n - 20, digest)) return 0;
            if (!CRYPTO_memcmp(digest, buf + n - 20, 20)) break;
            if (s->rxID == last) return 0;
            ++s->rxID;
        }
        ++s->rxID;
        if (get16(buf) > n - 22 || n - 22 - get16(buf) >= 16) return 0;
        s->offset = 2;
        s->remaining = get16(buf);
    }
    if (s->remaining && !s->loggedRx) {
        s->loggedRx = 1;
        rfbClientLog("Apple: encrypted session record received (%s)\n",
                     s->mode == CBC ? "AES-CBC" : "ComCryption");
    }
    return s->remaining != 0;
}

// Called after the encrypted SetPixelFormat, SetEncodings and first request.
// Leave the checked record buffered for the normal message loop.
rfbBool appleConfirmSession(rfbClient *c) {
    if (!appleRequireSession(c)) return TRUE;
    Session *s = session(c);
    if (!s || s->mode != COMCRYPTION || !s->loggedTx) return FALSE;
    unsigned saved = c->readTimeout;
    if (!saved || saved > 15) c->readTimeout = 15;
    int ok = unwrap(c, s);
    c->readTimeout = saved;
    if (!ok) {
        rfbClientErr("Apple: encrypted response missing or invalid, closing connection\n");
        return fail(c, s);
    }
    s->confirmed = 1;
    rfbClientLog("Apple: native session encryption confirmed in both directions\n");
    return TRUE;
}

rfbBool ReadFromRFBServer(rfbClient *c, char *out, unsigned int n) {
    Session *s = session(c);
    if (!s) return avncRawRead(c, out, n);
    if (s->failed || !out) return FALSE;
    if (!s->mode) return avncRawRead(c, out, n);
    while (n) {
        if (!s->remaining && !unwrap(c, s)) return fail(c, s);
        size_t count = n < s->remaining ? n : s->remaining;
        memcpy(out, s->incoming + s->offset, count);
        s->offset += count;
        s->remaining -= count;
        out += count;
        n -= count;
    }
    return TRUE;
}

static rfbBool writeLocked(rfbClient *c, Session *s, const char *buf, unsigned int n) {
    if (s->failed) return FALSE;
    if (!s->mode) return avncRawWrite(c, buf, n) || fail(c, s);
    while (n) {
        int count = n < CHUNK ? (int)n : CHUNK;
        int size = wrap(s, buf, count);
        if (!size) return fail(c, s);
        put16(s->outgoing, size);
        if (!avncRawWrite(c, (char *)s->outgoing, 2 + size)) return fail(c, s);
        if (!s->loggedTx) {
            s->loggedTx = 1;
            rfbClientLog("Apple: encrypted session record sent (%s)\n",
                         s->mode == CBC ? "AES-CBC" : "ComCryption");
        }
        buf += count;
        n -= count;
    }
    return TRUE;
}

// A clipboard or desktop-size message must not be split by another thread's
// framebuffer request or a key change between the header and the body.
rfbBool avncWritePair(rfbClient *c, const void *header, unsigned int headerSize,
                      const void *body, unsigned int bodySize) {
    Session *s = session(c);
    if (!s) return avncRawWrite(c, header, headerSize) &&
                   (!bodySize || avncRawWrite(c, body, bodySize));
    pthread_mutex_lock(&s->writeLock);
    rfbBool ok;
    // Keep small multipart messages such as clipboard updates in one record.
    if (s->mode == COMCRYPTION && bodySize && headerSize <= CHUNK &&
        bodySize <= CHUNK - headerSize) {
        uint8_t *joined = malloc(headerSize + bodySize);
        if (!joined) ok = fail(c, s);
        else {
            memcpy(joined, header, headerSize);
            memcpy(joined + headerSize, body, bodySize);
            ok = writeLocked(c, s, (char *)joined, headerSize + bodySize);
            OPENSSL_cleanse(joined, headerSize + bodySize);
            free(joined);
        }
    } else {
        ok = writeLocked(c, s, header, headerSize) &&
             (!bodySize || writeLocked(c, s, body, bodySize));
    }
    pthread_mutex_unlock(&s->writeLock);
    return ok;
}

rfbBool WriteToRFBServer(rfbClient *c, const char *buf, unsigned int n) {
    return avncWritePair(c, buf, n, NULL, 0);
}

static int changeKeys(Session *s, const uint8_t *info, int mode) {
    if (!s->tx) s->tx = EVP_CIPHER_CTX_new();
    if (!s->rx) s->rx = EVP_CIPHER_CTX_new();
    if (!s->incoming) s->incoming = malloc(RECORD_MAX);
    if (!s->outgoing) s->outgoing = malloc(RECORD_MAX + 2);
    if (!s->incoming || !s->outgoing || !s->tx || !s->rx || s->remaining) return 0;
    if (s->required && mode != COMCRYPTION) return 0;
    if (get32(info) != 1 && !(s->required && s->mode == COMCRYPTION && get32(info) > 1))
        return 0;
    if (mode == CBC) {
        if (s->mode != CLEAR || get32(info + 4) != 128) return 0;
    } else {
        uint8_t keyIV[32], zero[16] = {0};
        if (!memcmp(info + 4, zero, 16) || !memcmp(info + 20, zero, 16) ||
            !appleECB(s->required ? s->inputKey : s->loginKey, info + 4, keyIV, 32, 0)) return 0;
        int ok = EVP_EncryptInit_ex(s->tx, EVP_aes_128_cbc(), NULL, keyIV, keyIV + 16) &&
                 EVP_DecryptInit_ex(s->rx, EVP_aes_128_cbc(), NULL, keyIV, keyIV + 16) &&
                 EVP_CIPHER_CTX_set_padding(s->tx, 0) && EVP_CIPHER_CTX_set_padding(s->rx, 0);
        memcpy(s->inputKey, keyIV, 16);
        OPENSSL_cleanse(keyIV, sizeof(keyIV));
        if (!ok) return 0;
        if (!s->required) s->txID = s->rxID = 0;
    }
    s->loggedTx = s->loggedRx = 0;
    s->mode = mode;
    return 1;
}

// In particular, a Mac may send an idle notification every two seconds.
rfbBool appleStateChange(rfbClient *c) {
    uint8_t header[3], body[4];
    if (!ReadFromRFBServer(c, (char *)header, 3) || get16(header + 1) != 4 ||
        !ReadFromRFBServer(c, (char *)body, 4) || get16(body) != 1)
        return fail(c, session(c));
    if (get16(body + 2) == 1) {
        errno = ECONNRESET;
        return FALSE;
    }
    return TRUE;
}

rfbBool appleTransition(rfbClient *c, int32_t encoding) {
    Session *s = session(c);
    uint8_t info[36];
    int mode = encoding == -267 ? CBC : COMCRYPTION;
    rfbClientLog("Apple: protection announcement %d\n", encoding);
    pthread_mutex_lock(&s->writeLock);
    // Consume the announcement under the old protection. Bytes already
    // fetched by LibVNCClient after this boundary remain raw in its buffer.
    int ok = ReadFromRFBServer(c, (char *)info, mode == CBC ? 8 : 36) &&
             changeKeys(s, info, mode);
    if (!ok) fail(c, s);
    pthread_mutex_unlock(&s->writeLock);
    return ok;
}

static int inputLocked(rfbClient *c, Session *s, uint8_t block[16], int type) {
    uint8_t msg[26] = {type, 0, 0,22, 0,1, 0,12, 0,0};
    int header = type == 0x17 ? 10 : 2;
    int ok = type && appleECB(s->inputKey, block, msg + header, 16, 1) &&
             writeLocked(c, s, (char *)msg, header + 16);
    OPENSSL_cleanse(block, 16);
    return ok || fail(c, s);
}

rfbBool appleKey(rfbClient *c, uint32_t key, rfbBool down) {
    Session *s = session(c);
    uint8_t block[16] = {0xff, !!down};
    put32(block + 2, key);
    if (s->keyboard == 0x17) put16(block + 12, 198); // ANSI, keysym only
    pthread_mutex_lock(&s->writeLock);
    int ok = inputLocked(c, s, block, s->keyboard);
    pthread_mutex_unlock(&s->writeLock);
    return ok;
}

rfbBool applePointer(rfbClient *c, int x, int y, int mask) {
    Session *s = session(c);
    // Apple's native order is left, right, middle. Wheel buttons use RFB.
    mask = (mask & ~6) | ((mask & 2) << 1) | ((mask & 4) >> 1);
    uint8_t block[16] = {0};
    block[10] = 0xff;
    block[11] = mask;
    put16(block + 12, x < 0 ? 0 : x);
    put16(block + 14, y < 0 ? 0 : y);
    if (!s->pointer || (mask & ~7)) {
        block[10] = rfbPointerEvent;
        return WriteToRFBServer(c, (char *)block + 10, 6);
    }
    pthread_mutex_lock(&s->writeLock);
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        uint64_t now = (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
        uint64_t delta = s->lastPointer ? now - s->lastPointer : 0;
        put32(block + 6, delta > UINT32_MAX ? UINT32_MAX : delta);
        s->lastPointer = now;
    }
    int ok = inputLocked(c, s, block, 0x10);
    pthread_mutex_unlock(&s->writeLock);
    return ok;
}
