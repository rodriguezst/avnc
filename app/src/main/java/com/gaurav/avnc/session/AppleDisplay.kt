// SPDX-License-Identifier: GPL-3.0-or-later

package com.gaurav.avnc.session

private const val STARTUP_WINDOW_MS = 6000L
private const val REFRESH_GRACE_MS = 1000L

/**
 * Returns the profile security value for a single reconnect, or null to keep
 * the current client. The native reader reports zero for a usable display or
 * non-Apple session, -1 while waiting, and the Apple wire type only after a
 * full black frame and a refresh request. Read errors propagate to the caller.
 */
internal fun awaitAppleDisplay(security: Int,
                               stopped: () -> Boolean,
                               status: () -> Int,
                               processMessage: () -> Unit,
                               now: () -> Long): Int? {
    val deadline = now() + STARTUP_WINDOW_MS
    var retryAt: Long? = null
    while (!stopped()) {
        val type = status()
        val time = now()
        if (type == 0 || time >= deadline) break
        if (type > 0) {
            if (retryAt == null) retryAt = time + REFRESH_GRACE_MS
            // Pin Automatic to the original Apple type. Explicit profiles
            // retain the chosen subtype and encryption requirement.
            if (time >= retryAt) return if (security == 0) type else security
        }
        processMessage()
    }
    return null
}
