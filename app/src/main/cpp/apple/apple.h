// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <rfb/rfbclient.h>

#ifdef __cplusplus
extern "C" {
#endif

// Negative choices are local profile values. Only positive RFB types go on the wire.
enum { APPLE_MAC = 33, APPLE_SRP = 36, AVNC_REQUIRE_TLS = -1, AVNC_RSA_SRP = -2,
       AVNC_FULL_SRP = -3, AVNC_FULL_RSA_SRP = -4, AVNC_FULL_MAC = -5 };
enum { PROTECTION_NONE, APPLE_LOGIN, APPLE_KEYBOARD, APPLE_INPUT, PROTECTION_FULL, APPLE_FULL };

rfbBool avncConfigureSecurity(rfbClient *client, int type, rfbBool preferAccount);
rfbBool avncRequireTLS(rfbClient *client);
rfbBool appleVersion(rfbClient *client);
int appleSelect(rfbClient *client, const uint8_t *types, int count);
rfbBool appleAuthenticate(rfbClient *client);
rfbBool appleRequireSession(rfbClient *client);
rfbBool appleConfirmSession(rfbClient *client);
rfbBool appleServerInit(rfbClient *client);
rfbBool appleActive(rfbClient *client);
int avncProtection(rfbClient *client);
void appleDecodedRect(rfbClient *client, int encoding, int x, int y, int width, int height);
void appleFinishedUpdate(rfbClient *client);
int appleStartupDisplay(rfbClient *client);
rfbBool appleCheckDisplay(rfbClient *client);
void appleCleanup(rfbClient *client);
rfbBool appleKey(rfbClient *client, uint32_t key, rfbBool down);
rfbBool applePointer(rfbClient *client, int x, int y, int mask);
rfbBool appleStateChange(rfbClient *client);
rfbBool appleTransition(rfbClient *client, int32_t encoding);
rfbBool avncWritePair(rfbClient *client, const void *header, unsigned int headerSize,
                      const void *body, unsigned int bodySize);
rfbBool appleBuffered(rfbClient *client);

// The original LibVNCClient I/O functions, including its socket read-ahead.
rfbBool avncRawRead(rfbClient *client, char *out, unsigned int n);
rfbBool avncRawWrite(rfbClient *client, const char *buf, unsigned int n);

#ifdef __cplusplus
}
#endif
