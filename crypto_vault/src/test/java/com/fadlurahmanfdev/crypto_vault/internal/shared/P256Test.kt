package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.EcTestVectors
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.interfaces.ECPublicKey

class P256Test {
    private val rfc = EcTestVectors.rfc5903Initiator.publicKeyBytes

    @Test
    fun accepts_a_valid_key_and_gives_the_uncompressed_point() {
        val key = P256.decodePublicKey(rfc)
        assertEquals(65, key.point.size)
        assertEquals(4, key.point[0].toInt())
        assertArrayEquals(rfc, key.encoded)
    }

    @Test
    fun the_canonical_form_of_a_provider_key_is_the_same_bytes() {
        val pair = EcTestVectors.jcaKeyPair()
        assertArrayEquals(pair.public.encoded, P256.canonical(pair.public as ECPublicKey).encoded)
    }

    @Test
    fun rejects_the_wrong_length_and_trailing_bytes() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(ByteArray(0)) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(rfc.copyOf(90)) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(rfc + 0) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(ByteArray(44) { 1 }) }
    }

    @Test
    fun rejects_another_curve() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(EcTestVectors.p384().public.encoded) }
    }

    @Test
    fun rejects_a_point_that_is_not_on_the_curve() {
        val offCurve = rfc.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(offCurve) }
        val zero = EcTestVectors.publicKey("00".repeat(32), "00".repeat(32))
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(zero) }
    }

    @Test
    fun rejects_a_coordinate_that_is_not_smaller_than_the_field_size() {
        val p = EcTestVectors.FIELD.toString(16).padStart(64, '0')
        val y = "00".repeat(32)
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(EcTestVectors.publicKey(p, y)) }
        val x = EcTestVectors.rfc5903Initiator.publicKeyBytes.copyOfRange(27, 59)
        val tooBigY = EcTestVectors.FIELD.toString(16).padStart(64, '0')
        val key = EcTestVectors.publicKey(x.joinToString("") { "%02x".format(it) }, tooBigY)
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePublicKey(key) }
    }

    @Test
    fun rejects_compressed_and_hybrid_points() {
        val x = rfc.copyOfRange(27, 59)
        val y = rfc.copyOfRange(59, 91)
        val compressed = byteArrayOf(2) + x
        val hybrid = byteArrayOf(6) + x + y
        val infinity = byteArrayOf(0)
        listOf(compressed, hybrid, infinity).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) {
                P256.decodePublicKey(EcTestVectors.publicKeyWithPoint(it))
            }
        }
    }

    @Test
    fun rejects_a_private_key_on_another_curve_or_garbage() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePrivateKey(EcTestVectors.p384().private.encoded) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { P256.decodePrivateKey(ByteArray(32) { 3 }) }
        P256.decodePrivateKey(EcTestVectors.rfc5903Initiator.privateKeyBytes)
    }
}
