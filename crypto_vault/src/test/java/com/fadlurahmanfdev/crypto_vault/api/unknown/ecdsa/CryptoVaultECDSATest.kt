package com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa

import com.fadlurahmanfdev.crypto_vault.EcTestVectors
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.fixed32
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.tampered
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class CryptoVaultECDSATest {
    private val ecdsa = CryptoVaultECDSA.create()
    private val data = "sample".toByteArray()

    /** DER from raw, written here on purpose and not with the library code. */
    private fun der(raw: ByteArray): ByteArray {
        fun integer(bytes: ByteArray): ByteArray {
            val stripped = bytes.dropWhile { it == 0.toByte() }.toByteArray()
            val trimmed = if (stripped.isEmpty()) byteArrayOf(0) else stripped
            val body = if (trimmed[0] < 0) byteArrayOf(0) + trimmed else trimmed
            return byteArrayOf(2, body.size.toByte()) + body
        }
        val body = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private fun jcaVerify(
        publicKeyBytes: ByteArray,
        message: ByteArray,
        raw: ByteArray,
    ): Boolean {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKeyBytes))
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(message)
            verify(der(raw))
        }
    }

    @Test
    fun generates_keys_in_the_documented_formats() {
        val pair = ecdsa.generateKey()
        assertEquals(91, pair.publicKeyBytes.size)
        assertFalse(pair.privateKeyBytes.contentEquals(ecdsa.generateKey().privateKeyBytes))
    }

    @Test
    fun signs_64_bytes_and_verifies() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        assertEquals(64, signature.size)
        assertTrue(ecdsa.verify(pair.publicKeyBytes, data, signature))
        val empty = ecdsa.sign(pair.privateKeyBytes, ByteArray(0))
        assertTrue(ecdsa.verify(pair.publicKeyBytes, ByteArray(0), empty))
    }

    @Test
    fun signs_exactly_the_bytes_it_is_given() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        assertTrue(jcaVerify(pair.publicKeyBytes, data, signature))
        assertFalse(jcaVerify(pair.publicKeyBytes, "other".toByteArray(), signature))
    }

    @Test
    fun verifies_a_signature_made_outside_the_library() {
        val key = EcTestVectors.rfc6979
        val signature = hex(FIXED_SIGNATURE)
        assertTrue(ecdsa.verify(key.publicKeyBytes, data, signature))
        assertFalse(ecdsa.verify(key.publicKeyBytes, "other".toByteArray(), signature))
    }

    @Test
    fun rejects_the_wrong_key_data_and_every_changed_signature_byte() {
        val pair = ecdsa.generateKey()
        val other = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        assertFalse(ecdsa.verify(other.publicKeyBytes, data, signature))
        assertFalse(ecdsa.verify(pair.publicKeyBytes, data.tampered(), signature))
        signature.indices.forEach {
            assertFalse("byte $it", ecdsa.verify(pair.publicKeyBytes, data, signature.withByteFlipped(it)))
        }
    }

    @Test
    fun rejects_signatures_of_the_wrong_shape_with_false() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        val n = EcTestVectors.ORDER
        val r = signature.copyOfRange(0, 32)
        val s = signature.copyOfRange(32, 64)
        listOf(
            ByteArray(0),
            signature.copyOf(63),
            signature + 0,
            fixed32(BigInteger.ZERO) + s,
            r + fixed32(BigInteger.ZERO),
            fixed32(n) + s,
            r + fixed32(n),
            ByteArray(64) { -1 },
        ).forEach { assertFalse(ecdsa.verify(pair.publicKeyBytes, data, it)) }
    }

    @Test
    fun the_twin_signature_is_also_valid() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        val twin = signature.copyOfRange(0, 32) + fixed32(EcTestVectors.ORDER.subtract(s))
        assertTrue(ecdsa.verify(pair.publicKeyBytes, data, twin))
    }

    @Test
    fun rejects_too_much_data() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        val tooBig = ByteArray(16 * 1024 * 1024 + 1)
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ecdsa.sign(pair.privateKeyBytes, tooBig) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ecdsa.verify(pair.publicKeyBytes, tooBig, signature)
        }
    }

    @Test
    fun rejects_bad_keys_with_invalid_key() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, data)
        val p384 = EcTestVectors.p384()
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.sign(ByteArray(32), data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.sign(p384.private.encoded, data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.verify(ByteArray(0), data, signature) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.verify(p384.public.encoded, data, signature) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdsa.verify(pair.publicKeyBytes.withByteFlipped(90), data, signature)
        }
    }

    private companion object {
        /** `r | s` of the RFC 6979 key over `sample` with SHA-256 (RFC 6979, appendix A.2.5). */
        const val FIXED_SIGNATURE =
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" +
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    }
}
