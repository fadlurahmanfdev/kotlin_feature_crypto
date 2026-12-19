package com.fadlurahmanfdev.crypto_vault.api.ecdsa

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
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class CryptoVaultECDSATest {
    private val ecdsa = CryptoVaultECDSA.create()
    private val context = "crypto_vault/test/v1/login-42".toByteArray()
    private val data = "sample".toByteArray()

    /** The signed message, built here on purpose and not with the library code. */
    private fun message(
        context: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val fields = listOf("crypto_vault/ecdsa-p256/v1".toByteArray(), context, data)
        val buffer = ByteBuffer.allocate(fields.sumOf { 4 + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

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
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        assertEquals(64, signature.size)
        assertTrue(ecdsa.verify(pair.publicKeyBytes, context, data, signature))
        val empty = ecdsa.sign(pair.privateKeyBytes, context, ByteArray(0))
        assertTrue(ecdsa.verify(pair.publicKeyBytes, context, ByteArray(0), empty))
    }

    @Test
    fun signs_the_documented_message() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        assertTrue(jcaVerify(pair.publicKeyBytes, message(context, data), signature))
        assertFalse(jcaVerify(pair.publicKeyBytes, data, signature))
    }

    @Test
    fun verifies_a_signature_made_outside_the_library() {
        val key = EcTestVectors.rfc6979
        val signature = hex(FIXED_SIGNATURE)
        assertTrue(ecdsa.verify(key.publicKeyBytes, context, data, signature))
        assertFalse(ecdsa.verify(key.publicKeyBytes, context, "other".toByteArray(), signature))
        assertFalse(ecdsa.verify(key.publicKeyBytes, "other".toByteArray(), data, signature))
    }

    @Test
    fun rejects_the_wrong_key_context_data_and_every_changed_signature_byte() {
        val pair = ecdsa.generateKey()
        val other = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        assertFalse(ecdsa.verify(other.publicKeyBytes, context, data, signature))
        assertFalse(ecdsa.verify(pair.publicKeyBytes, "other".toByteArray(), data, signature))
        assertFalse(ecdsa.verify(pair.publicKeyBytes, context, data.tampered(), signature))
        signature.indices.forEach {
            assertFalse("byte $it", ecdsa.verify(pair.publicKeyBytes, context, data, signature.withByteFlipped(it)))
        }
    }

    @Test
    fun a_field_cannot_move_into_its_neighbour() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, "ab".toByteArray(), "c".toByteArray())
        assertFalse(ecdsa.verify(pair.publicKeyBytes, "a".toByteArray(), "bc".toByteArray(), signature))
    }

    @Test
    fun rejects_signatures_of_the_wrong_shape_with_false() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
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
        ).forEach { assertFalse(ecdsa.verify(pair.publicKeyBytes, context, data, it)) }
    }

    @Test
    fun the_twin_signature_is_also_valid() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        val twin = signature.copyOfRange(0, 32) + fixed32(EcTestVectors.ORDER.subtract(s))
        assertTrue(ecdsa.verify(pair.publicKeyBytes, context, data, twin))
    }

    @Test
    fun rejects_a_bad_context_and_too_much_data() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ecdsa.sign(pair.privateKeyBytes, ByteArray(0), data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ecdsa.verify(pair.publicKeyBytes, ByteArray(0), data, signature)
        }
        val tooBig = ByteArray(16 * 1024 * 1024 + 1)
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ecdsa.sign(pair.privateKeyBytes, context, tooBig) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ecdsa.verify(pair.publicKeyBytes, context, tooBig, signature)
        }
    }

    @Test
    fun rejects_bad_keys_with_invalid_key() {
        val pair = ecdsa.generateKey()
        val signature = ecdsa.sign(pair.privateKeyBytes, context, data)
        val p384 = EcTestVectors.p384()
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.sign(ByteArray(32), context, data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.sign(p384.private.encoded, context, data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.verify(ByteArray(0), context, data, signature) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdsa.verify(p384.public.encoded, context, data, signature) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdsa.verify(pair.publicKeyBytes.withByteFlipped(90), context, data, signature)
        }
    }

    private companion object {
        /** `r | s` of the RFC 6979 key over `message("crypto_vault/test/v1/login-42", "sample")`, made with the JCA. */
        const val FIXED_SIGNATURE =
            "17bd97399aca3f843924f47baab043b5e62a971115b3aaa6e785b5241a49d0c5" +
                "241842f601f9fc7ccc22269f156feaa2043096c3b852ad4af73970da49211df1"
    }
}
