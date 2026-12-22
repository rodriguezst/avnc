// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal.h"

// Reader thread only. Metadata and cursor updates do not paint the desktop.
void appleDecodedRect(rfbClient *c, int encoding, int x, int y, int width, int height) {
    AppleDisplay *s = appleDisplay(c);
    if (s->savedEncodings && encoding == rfbEncodingRaw) s->rawReceived = 1;
    if (s->receivedPixels && !s->needsRefresh) return;
    s->pendingPixels = 1;
    // Inspect just the changed region while starting up. Cursor and size
    // notifications never reach this hook. The fourth byte is padding.
    if (s->nonBlack || !c->frameBuffer || c->format.bitsPerPixel != 32 ||
        x < 0 || y < 0 || x + width > c->width || y + height > c->height) return;
    if (!x && !y && width == c->width && height == c->height) s->fullRect = 1;
    for (int row = y; row < y + height; ++row) {
        const uint8_t *pixel = c->frameBuffer + 4 * ((size_t)row * c->width + x);
        for (int col = 0; col < width; ++col, pixel += 4) {
            if (pixel[0] | pixel[1] | pixel[2]) {
                s->nonBlack = 1;
                return;
            }
        }
    }
}

void appleFinishedUpdate(rfbClient *c) {
    AppleDisplay *s = appleDisplay(c);
    if (!s->pendingPixels) return;
    s->pendingPixels = 0;
    if (!s->receivedPixels) {
        if (s->displayStart) c->readTimeout = s->savedTimeout;
        s->receivedPixels = 1;
        s->needsRefresh = !s->nonBlack;
        if (s->needsRefresh) rfbClientLog("Apple: initial display is black\n");
    } else if (s->nonBlack) {
        s->needsRefresh = 0;
        rfbClientLog("Apple: display recovered after %d full requests\n", s->refreshCount);
    }
}

// Only queried by the message reader before handing the session to the UI.
// A partial black tile, resize, or idle message cannot establish a blank desktop.
int appleStartupDisplay(rfbClient *c) {
    AppleDisplay *s = appleDisplay(c);
    if (!s || c->pauseFramebufferUpdates || s->nonBlack || !appleCanReconnect(c)) return 0;
    if (!s->receivedPixels) return -1;
    if (!s->needsRefresh || !s->fullRect) return 0;
    return s->refreshCount ? (int)c->authScheme : -1;
}

static int waitingForDisplay(AppleDisplay *s) {
    return s && (!s->receivedPixels || s->needsRefresh || s->savedEncodings);
}

rfbBool appleCheckDisplay(rfbClient *c) {
    if (!waitingForDisplay(appleDisplay(c))) return TRUE;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return TRUE;
    return appleCheckDisplayAt(c, now.tv_sec);
}

// A newly started Mac display can return a complete but black ZRLE frame.
// Give it time to wake, then refresh in place. A genuinely black desktop
// must remain connected and must not trigger unbounded 4K downloads.
static rfbBool refreshBlank(rfbClient *c, AppleDisplay *s, time_t now) {
    if (s->savedEncodings && (s->rawReceived || !s->needsRefresh ||
                              c->pauseFramebufferUpdates || now >= s->nextRefresh)) {
        c->appData.encodingsString = s->savedEncodings;
        s->savedEncodings = NULL;
        if (!SetFormatAndEncodings(c)) return FALSE;
    }
    if (!s->needsRefresh) return TRUE;
    if (!s->nextRefresh || c->pauseFramebufferUpdates) {
        s->nextRefresh = now + 1;
        return TRUE;
    }
    if (now < s->nextRefresh) return TRUE;
    if (s->refreshCount == 3) {
        s->needsRefresh = 0;
        rfbClientLog("Apple: initial display still black, resuming normal updates\n");
        return TRUE;
    }
    ++s->refreshCount;
    s->nextRefresh = now + (1 << s->refreshCount);
    if (s->refreshCount == 2 && strcmp(c->appData.encodingsString, "raw")) {
        s->savedEncodings = c->appData.encodingsString;
        c->appData.encodingsString = "raw";
        if (!SetFormatAndEncodings(c)) return FALSE;
    }
    rfbClientLog("Apple: black display refresh %d, encodings %s\n",
                 s->refreshCount, c->appData.encodingsString);
    return SendFramebufferUpdateRequest(c, 0, 0, c->width, c->height, FALSE);
}

rfbBool appleCheckDisplayAt(rfbClient *c, time_t now) {
    AppleDisplay *s = appleDisplay(c);
    if (!waitingForDisplay(s)) return TRUE;
    if (s->receivedPixels) return refreshBlank(c, s, now);
    if (!s->displayStart) {
        s->savedTimeout = c->readTimeout;
        if (!c->readTimeout || c->readTimeout > 30) c->readTimeout = 30;
    }
    if (!s->displayStart || c->pauseFramebufferUpdates) {
        s->displayStart = now;
        s->retried = 0;
        return TRUE;
    }
    time_t elapsed = now - s->displayStart;
    if (elapsed >= 30) {
        rfbClientErr("Apple: no display pixels after 30 seconds\n");
        errno = ETIMEDOUT;
        return FALSE;
    }
    if (elapsed >= 5 && !s->retried) {
        s->retried = 1;
        rfbClientLog("Apple: requesting full display again\n");
        return SendFramebufferUpdateRequest(c, 0, 0, c->width, c->height, FALSE);
    }
    return TRUE;
}
