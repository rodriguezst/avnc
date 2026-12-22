// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "apple.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <errno.h>
#include <time.h>
#include <string.h>

static inline uint16_t get16(const uint8_t *p) {
    return (p[0] << 8) | p[1];
}
static inline uint32_t get32(const uint8_t *p) {
    return ((uint32_t)get16(p) << 16) | get16(p + 2);
}
static inline void put16(uint8_t *p, uint16_t n) {
    p[0] = n >> 8;
    p[1] = n;
}
static inline void put32(uint8_t *p, uint32_t n) {
    put16(p, n >> 16);
    put16(p + 2, n);
}

// Owned by the session and accessed only on the RFB reader thread.
typedef struct {
    time_t displayStart;
    int retried, pendingPixels, needsRefresh;
    int refreshCount, nonBlack, rawReceived, fullRect;
    time_t nextRefresh;
    const char *savedEncodings;
    int receivedPixels;
    unsigned int savedTimeout;
} AppleDisplay;

AppleDisplay *appleDisplay(rfbClient *client);
rfbBool appleCanReconnect(rfbClient *client);
rfbBool appleCheckDisplayAt(rfbClient *client, time_t now);
rfbBool appleECB(const uint8_t key[16], const uint8_t *in, uint8_t *out, int size, int encrypt);
rfbBool appleInstall(rfbClient *client, const uint8_t key[16]);
rfbBool appleSRP(rfbClient *client, EVP_PKEY *rsa, const char *user, const char *password, uint8_t key[16]);
