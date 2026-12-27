// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

package com.exokomodo.vigil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VigilStatusTest {
    private fun health(
        tunnel: Boolean? = true,
        lockedDown: Boolean? = true,
        locks: Boolean? = true,
        dns: Boolean? = true,
    ) = VigilMeasuredHealth(tunnel, lockedDown, locks, dns)

    @Test
    fun `it says protected only when each part was measured and is in place`() {
        assertEquals(VigilProtection.PROTECTED, protectionOf(isSetUp = true, health(), hasPolicy = true))
        val missing = listOf(health(tunnel = false), health(lockedDown = false), health(locks = false))
        for (health in missing) {
            assertEquals(VigilProtection.NOT_PROTECTED, protectionOf(isSetUp = true, health, hasPolicy = true))
        }
        assertEquals(VigilProtection.NOT_PROTECTED, protectionOf(isSetUp = true, health(), hasPolicy = false))
        val unknown = listOf(health(tunnel = null), health(lockedDown = null), health(locks = null))
        for (health in unknown) {
            assertEquals(VigilProtection.UNKNOWN, protectionOf(isSetUp = true, health, hasPolicy = true))
        }
    }

    @Test
    fun `what is known to be missing wins over what is unknown`() {
        val health = health(lockedDown = null, locks = false)
        assertEquals(VigilProtection.NOT_PROTECTED, protectionOf(isSetUp = true, health, hasPolicy = true))
    }

    @Test
    fun `a DNS server that does not answer takes away no protection`() {
        for (dns in listOf(false, null)) {
            assertEquals(VigilProtection.PROTECTED, protectionOf(isSetUp = true, health(dns = dns), hasPolicy = true))
        }
    }

    @Test
    fun `a phone that was never set up is not protected, whatever else is measured`() {
        assertEquals(VigilProtection.NOT_SET_UP, protectionOf(isSetUp = false, health(), hasPolicy = true))
    }

    @Test
    fun `each state has a text of its own`() {
        assertEquals(VigilProtection.entries.size, VigilProtection.entries.map { it.text }.toSet().size)
    }

    private fun settings(key: String, name: String) =
        VigilProvisioningExtras("https://vigil.example.test", "token", key, "TIER_2_HARDENED", moderatorName = name)

    @Test
    fun `the ally is the name in the setup code, with the ID of the pinned key`() {
        val ally = allyOf(settings(Kat.moderatorPk, "Sam"))!!
        assertEquals("Sam", ally.name)
        assertTrue(ally.keyId!!.startsWith("modkey_"))
        assertNotEquals(ally.keyId, allyOf(settings(TestAlly().publicKey, "Sam"))!!.keyId)
    }

    @Test
    fun `an ally without a name still has a key, and a key that Rust refuses has no ID`() {
        val unnamed = allyOf(settings(Kat.moderatorPk, ""))!!
        assertNull(unnamed.name)
        assertTrue(unnamed.keyId!!.startsWith("modkey_"))
        assertNull(allyOf(settings("no key", "Sam"))!!.keyId)
        assertNull(allyOf(null))
    }

    @Test
    fun `another name in a second code does not count as other keys`() {
        assertTrue(settings(Kat.moderatorPk, "Sam").pinsTheSameAs(settings(Kat.moderatorPk, "Alex")))
    }
}
