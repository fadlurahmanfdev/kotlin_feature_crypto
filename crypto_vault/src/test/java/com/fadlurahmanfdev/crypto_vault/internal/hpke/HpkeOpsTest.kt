package com.fadlurahmanfdev.crypto_vault.internal.hpke

import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HpkeOpsTest {
    @Test
    fun sizes_match_the_documented_table() {
        assertEquals(32, HpkeOps.publicKeySize(HPKESuite.X25519))
        assertEquals(32, HpkeOps.privateKeySize(HPKESuite.X25519))
        assertEquals(32, HpkeOps.encapsulatedKeyBytes(HPKESuite.X25519))
        assertEquals(1216, HpkeOps.publicKeySize(HPKESuite.X_WING))
        assertEquals(32, HpkeOps.privateKeySize(HPKESuite.X_WING))
        assertEquals(1120, HpkeOps.encapsulatedKeyBytes(HPKESuite.X_WING))
        assertEquals(16, HpkeOps.TAG_BYTES)
    }

    @Test
    fun x25519_is_always_supported() {
        assertTrue(HpkeOps.isSupported(HPKESuite.X25519))
    }

    @Test
    fun generated_keys_have_the_suite_sizes() {
        val key = HpkeOps.generateKey(HPKESuite.X25519)

        assertEquals(HpkeOps.privateKeySize(HPKESuite.X25519), key.privateKeyBytes.size)
        assertEquals(HpkeOps.publicKeySize(HPKESuite.X25519), key.publicKeyBytes.size)
    }
}
