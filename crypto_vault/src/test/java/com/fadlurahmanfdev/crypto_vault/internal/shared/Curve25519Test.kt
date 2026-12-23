package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.google.crypto.tink.subtle.X25519
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Curve25519Test {
    @Test
    fun only_small_order_points_are_unsafe() {
        // The points of order 4 (u = 0) and 1 (u = 1).
        assertTrue(Curve25519.isUnsafeX25519Point(ByteArray(32)))
        assertTrue(Curve25519.isUnsafeX25519Point(ByteArray(32).also { it[0] = 1 }))
        assertFalse(Curve25519.isUnsafeX25519Point(X25519.publicFromPrivate(X25519.generatePrivateKey())))
    }
}
