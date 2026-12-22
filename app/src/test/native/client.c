// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal.h"
#include <stdlib.h>
#include <string.h>
#include <signal.h>

static char *user, *password;

static rfbBool verifyKey(rfbClient *c, const unsigned char *der, int len) {
    return (c->authScheme == APPLE_MAC || c->authScheme == rfbVeNCrypt) && len > 0 && der[0] == 0x30 && strcmp(user, "reject-key");
}

static char *getPassword(rfbClient *c) {
    return strdup(password);
}

static rfbCredential *credentials(rfbClient *c, int type) {
    rfbCredential *cred = calloc(1, sizeof(*cred));
    if (type == rfbCredentialTypeX509) return cred;
    cred->userCredential.username = strdup(user);
    cred->userCredential.password = strdup(password);
    return cred;
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    signal(SIGPIPE, SIG_IGN);
    rfbClient *c = rfbGetClient(8, 3, 4);
    c->sock = atoi(argv[1]);
    free(c->serverHost);
    c->serverHost = strdup("localhost");
    user = argv[3];
    password = argv[4];
    c->GetCredential = credentials;
    c->VerifyServerCertificate = verifyKey;
    c->GetPassword = getPassword;
    if (!SetNonBlocking(c->sock)) return 2;
    c->canHandleNewFBSize = TRUE;
    c->appData.useRemoteCursor = TRUE;
    c->format.redShift = 16;
    c->format.blueShift = 0;
    if (getenv("TEST_TIMEOUT")) c->readTimeout = 1;
    const char *savedUser = getenv("TEST_DISCOVERY") ? "" : user;
    const char *savedPassword = getenv("TEST_DISCOVERY") ? "" : password;
    int ok = avncConfigureSecurity(c, atoi(argv[2]), *savedUser || !*savedPassword) && rfbClientInitialise(c);
    if (getenv("TEST_TIMEOUT") && (ok || errno != ETIMEDOUT)) return 2;
    if (ok) ok = !strcmp(c->desktopName, "Local test desktop");
    if (ok && getenv("TEST_RETRY")) {
        ok = appleCheckDisplayAt(c, 100) && appleCheckDisplayAt(c, 104) &&
             appleCheckDisplayAt(c, 105) && appleCheckDisplayAt(c, 129) &&
             !appleCheckDisplayAt(c, 130) && errno == ETIMEDOUT;
    }
    if (ok && getenv("TEST_STARTUP")) ok = appleStartupDisplay(c) == -1;
    for (int i = 0; ok && argc > 5 && i < atoi(argv[5]); ++i)
        ok = appleCheckDisplay(c) && WaitForMessage(c, 2000000) > 0 && HandleRFBServerMessage(c);
    if (ok && getenv("TEST_STARTUP")) {
        int partial = !strcmp(getenv("TEST_STARTUP"), "partial");
        ok = appleStartupDisplay(c) == (partial ? 0 : -1) &&
             appleCheckDisplayAt(c, 100) && appleCheckDisplayAt(c, 101) &&
             appleStartupDisplay(c) == (partial ? 0 : (int)c->authScheme) &&
             WaitForMessage(c, 2000000) > 0 && HandleRFBServerMessage(c);
        int black = !strcmp(getenv("TEST_STARTUP"), "black");
        if (ok) ok = appleStartupDisplay(c) == (black ? (int)c->authScheme : 0);
        c->pauseFramebufferUpdates = TRUE;
        if (ok) ok = appleStartupDisplay(c) == 0;
    }
    if (ok && getenv("TEST_BLANK")) {
        const char *scenario = getenv("TEST_BLANK");
        ok = appleDisplay(c)->receivedPixels && appleCheckDisplayAt(c, 100) &&
             appleCheckDisplayAt(c, 101) && WaitForMessage(c, 5000000) > 0 &&
             HandleRFBServerMessage(c);
        if (ok && !strcmp(scenario, "4k")) {
            ok = appleCheckDisplayAt(c, 102) && appleCheckDisplayAt(c, 103) &&
                 WaitForMessage(c, 5000000) > 0 && HandleRFBServerMessage(c) &&
                 appleCheckDisplayAt(c, 104);
        }
        if (ok && !strcmp(scenario, "dark")) {
            ok = appleCheckDisplayAt(c, 103) && appleCheckDisplayAt(c, 107) &&
                 appleCheckDisplayAt(c, 115) && appleCheckDisplayAt(c, 150);
        } else if (ok) {
            ok = !memcmp(c->frameBuffer, "\x11\x22\x33\0", 4) &&
                 appleCheckDisplayAt(c, 150);
        }
    }
    if (ok && getenv("TEST_DISCOVERY"))
        ok = !c->readTimeout && !memcmp(c->frameBuffer, "\x11\x22\x33\0", 4);
    if (ok) {
        printf("%d\n", avncProtection(c));
        ok = SendKeyEvent(c, 'a', TRUE) && SendPointerEvent(c, 10, 20, 4);
    }
    if (ok && getenv("TEST_FULL"))
        ok = SendPointerEvent(c, 11, 12, 8) && SendClientCutText(c, "private", 7);
    if (ok && argc > 6) {
        char *data = malloc(100000);
        memset(data, 'c', 100000);
        ok = SendClientCutText(c, data, 100000);
        free(data);
    }
    free(c->frameBuffer);
    rfbClientCleanup(c);
    return ok ? 0 : 1;
}
