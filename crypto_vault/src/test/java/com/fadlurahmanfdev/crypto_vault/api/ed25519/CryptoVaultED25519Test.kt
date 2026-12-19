package com.fadlurahmanfdev.crypto_vault.api.ed25519

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.tampered
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec

class CryptoVaultED25519Test {
    private val ed25519 = CryptoVaultED25519.create()
    private val context = "crypto_vault/test/v1/login-42".toByteArray()
    private val data = "sample".toByteArray()

    /** RFC 8032, section 7.1, test 1: the seed and the public key. */
    private val rfcSeed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    private val rfcPublicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

    /** The group order of Ed25519, little-endian bytes are made from it below. */
    private val order = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")

    /** The signed message, built here on purpose and not with the library code. */
    private fun message(
        context: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val fields = listOf("crypto_vault/ed25519/v1".toByteArray(), context, data)
        val buffer = ByteBuffer.allocate(fields.sumOf { 4 + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

    /** Signs with the JDK, a second implementation that shares no code with the library. */
    private fun jdkSign(
        seed: ByteArray,
        message: ByteArray,
    ): ByteArray {
        val key =
            KeyFactory.getInstance("Ed25519")
                .generatePrivate(EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed))
        return Signature.getInstance("Ed25519").run {
            initSign(key)
            update(message)
            sign()
        }
    }

    private fun jdkVerify(
        publicKeyBytes: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val spki = hex("302a300506032b6570032100") + publicKeyBytes
        val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
        return Signature.getInstance("Ed25519").run {
            initVerify(key)
            update(message)
            verify(signature)
        }
    }

    private fun littleEndian32(value: BigInteger): ByteArray = value.toByteArray().reversedArray().copyOf(32)

    @Test
    fun generates_keys_in_the_documented_formats() {
        val pair = ed25519.generateKey()
        assertEquals(32, pair.privateKeyBytes.size)
        assertEquals(32, pair.publicKeyBytes.size)
        assertFalse(pair.privateKeyBytes.contentEquals(ed25519.generateKey().privateKeyBytes))
    }

    @Test
    fun signs_64_bytes_and_verifies() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        assertEquals(64, signature.size)
        assertTrue(ed25519.verify(pair.publicKeyBytes, context, data, signature))
        val empty = ed25519.sign(pair.privateKeyBytes, context, ByteArray(0))
        assertTrue(ed25519.verify(pair.publicKeyBytes, context, ByteArray(0), empty))
    }

    @Test
    fun signing_is_deterministic() {
        val pair = ed25519.generateKey()
        assertArrayEquals(
            ed25519.sign(pair.privateKeyBytes, context, data),
            ed25519.sign(pair.privateKeyBytes, context, data),
        )
    }

    @Test
    fun signs_the_documented_message() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        assertTrue(jdkVerify(pair.publicKeyBytes, message(context, data), signature))
        assertFalse(jdkVerify(pair.publicKeyBytes, data, signature))
    }

    @Test
    fun verifies_a_signature_made_by_another_implementation() {
        val signature = jdkSign(rfcSeed, message(context, data))
        assertTrue(ed25519.verify(rfcPublicKey, context, data, signature))
        assertArrayEquals(signature, ed25519.sign(rfcSeed, context, data))
    }

    @Test
    fun matches_a_fixed_signature() {
        val signature = hex(FIXED_SIGNATURE)
        assertArrayEquals(signature, ed25519.sign(rfcSeed, context, data))
        assertTrue(ed25519.verify(rfcPublicKey, context, data, signature))
        assertFalse(ed25519.verify(rfcPublicKey, context, "other".toByteArray(), signature))
        assertFalse(ed25519.verify(rfcPublicKey, "other".toByteArray(), data, signature))
    }

    @Test
    fun rejects_the_wrong_key_context_data_and_every_changed_signature_byte() {
        val pair = ed25519.generateKey()
        val other = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        assertFalse(ed25519.verify(other.publicKeyBytes, context, data, signature))
        assertFalse(ed25519.verify(pair.publicKeyBytes, "other".toByteArray(), data, signature))
        assertFalse(ed25519.verify(pair.publicKeyBytes, context, data.tampered(), signature))
        signature.indices.forEach {
            assertFalse("byte $it", ed25519.verify(pair.publicKeyBytes, context, data, signature.withByteFlipped(it)))
        }
    }

    @Test
    fun a_field_cannot_move_into_its_neighbour() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, "ab".toByteArray(), "c".toByteArray())
        assertFalse(ed25519.verify(pair.publicKeyBytes, "a".toByteArray(), "bc".toByteArray(), signature))
    }

    @Test
    fun rejects_signatures_of_the_wrong_shape_with_false() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        listOf(ByteArray(0), signature.copyOf(63), signature + 0, ByteArray(64)).forEach {
            assertFalse(ed25519.verify(pair.publicKeyBytes, context, data, it))
        }
    }

    @Test
    fun rejects_a_signature_with_s_not_smaller_than_the_group_order() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        val s = BigInteger(1, signature.copyOfRange(32, 64).reversedArray())
        // S + L is the same number modulo L, so a verifier that skips the range check accepts it.
        val malleable = signature.copyOfRange(0, 32) + littleEndian32(s + order)
        assertFalse(ed25519.verify(pair.publicKeyBytes, context, data, malleable))
        val equalToOrder = signature.copyOfRange(0, 32) + littleEndian32(order)
        assertFalse(ed25519.verify(pair.publicKeyBytes, context, data, equalToOrder))
    }

    @Test
    fun rejects_a_signature_whose_r_is_a_small_order_point() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, context, data)
        SMALL_ORDER_POINTS.forEach {
            val forged = hex(it) + signature.copyOfRange(32, 64)
            assertFalse(it, ed25519.verify(pair.publicKeyBytes, context, data, forged))
        }
    }

    @Test
    fun rejects_public_keys_that_are_not_safe() {
        val signature = ed25519.sign(rfcSeed, context, data)
        // A valid point is accepted as a key, even when the signature does not match it.
        assertFalse(ed25519.verify(hex(ON_CURVE_POINT), context, data, signature))

        listOf(ByteArray(0), ByteArray(31), ByteArray(33), ByteArray(44)).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(it, context, data, signature) }
        }
        SMALL_ORDER_POINTS.forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(hex(it), context, data, signature) }
        }
        listOf(OFF_CURVE_POINT, NON_CANONICAL_POINT).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(hex(it), context, data, signature) }
        }
    }

    @Test
    fun reports_bad_input_with_codes() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.sign(ByteArray(31), context, data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.sign(ByteArray(64), context, data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ed25519.sign(rfcSeed, ByteArray(0), data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ed25519.verify(rfcPublicKey, ByteArray(0), data, ByteArray(64))
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ed25519.sign(rfcSeed, context, ByteArray(16 * 1024 * 1024 + 1))
        }
    }

    private companion object {
        /** Made by the JDK from the RFC 8032 test 1 seed, for context `crypto_vault/test/v1/login-42` and `sample`. */
        const val FIXED_SIGNATURE =
            "8ce6335e0db984fb120a40f66e04078ce51240f0fc3cdc1820611ea69695d257" +
                "64c2e585ea03a825efd5360f5a23f1417c3787cba4f6d9d461d68c943163a103"

        /** The eight points of order 1, 2, 4 and 8 in their canonical encodings. */
        val SMALL_ORDER_POINTS =
            listOf(
                "0100000000000000000000000000000000000000000000000000000000000000",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000080",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            )

        /** The point with y = 3. */
        const val ON_CURVE_POINT = "0300000000000000000000000000000000000000000000000000000000000000"

        /** y = 2 has no x on the curve. */
        const val OFF_CURVE_POINT = "0200000000000000000000000000000000000000000000000000000000000000"

        /** y = 3 written as 3 + p, which is not the canonical encoding. */
        const val NON_CANONICAL_POINT = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    }
}
