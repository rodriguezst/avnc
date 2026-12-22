// SPDX-License-Identifier: GPL-3.0-or-later

package com.gaurav.avnc.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.IOException

class AppleDisplayTest {
    private var reads = 0

    private fun startup(security: Int, vararg states: Int, cancelAfter: Int = 20): Int? {
        reads = 0
        return awaitAppleDisplay(security,
                                 stopped = { reads >= cancelAfter },
                                 status = { states[reads.coerceAtMost(states.lastIndex)] },
                                 processMessage = { reads++ },
                                 now = { reads * 500L })
    }

    @Test
    fun ordinarySessionDoesNotReadAhead() {
        assertNull(startup(30, 0))
        assertEquals(0, reads)
    }

    @Test
    fun visiblePixelsCancelTheRetry() {
        assertNull(startup(-4, -1, 33, 33, 0))
        assertEquals(3, reads)
    }

    @Test
    fun retryPreservesAuthenticationAndEncryption() {
        for ((profile, wire) in listOf(-5 to 33, -4 to 33, -3 to 36, -2 to 33, 33 to 33, 36 to 36)) {
            assertEquals(profile, startup(profile, -1, wire))
            assertEquals(3, reads)
            assertEquals(wire, startup(0, -1, wire))
        }
    }

    @Test
    fun cancellationAndTimeoutKeepTheCurrentClient() {
        assertNull(startup(-3, 36, cancelAfter = 1))
        assertEquals(1, reads)
        assertNull(startup(-3, -1))
        assertEquals(12, reads)
    }

    @Test(expected = IOException::class)
    fun readErrorsAreNeverRetried() {
        awaitAppleDisplay(-4, { false }, { 33 }, { throw IOException() }, { 0L })
    }
}
