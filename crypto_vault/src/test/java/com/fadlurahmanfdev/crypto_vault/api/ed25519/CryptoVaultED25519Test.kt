package com.fadlurahmanfdev.crypto_vault.api.ed25519

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.tampered
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.toHex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec

class CryptoVaultED25519Test {
    private val ed25519 = CryptoVaultED25519.create()
    private val data = "sample".toByteArray()

    /** RFC 8032, section 7.1, test 1: the seed and the public key. */
    private val rfcSeed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    private val rfcPublicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

    /** The group order of Ed25519, little-endian bytes are made from it below. */
    private val order = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")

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
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        assertEquals(64, signature.size)
        assertTrue(ed25519.verify(pair.publicKeyBytes, data, signature))
        val empty = ed25519.sign(pair.privateKeyBytes, ByteArray(0))
        assertTrue(ed25519.verify(pair.publicKeyBytes, ByteArray(0), empty))
    }

    @Test
    fun signing_is_deterministic() {
        val pair = ed25519.generateKey()
        assertArrayEquals(ed25519.sign(pair.privateKeyBytes, data), ed25519.sign(pair.privateKeyBytes, data))
    }

    @Test
    fun signs_exactly_the_bytes_it_is_given() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        assertTrue(jdkVerify(pair.publicKeyBytes, data, signature))
        assertFalse(jdkVerify(pair.publicKeyBytes, "other".toByteArray(), signature))
    }

    @Test
    fun verifies_a_signature_made_by_another_implementation() {
        val signature = jdkSign(rfcSeed, data)
        assertTrue(ed25519.verify(rfcPublicKey, data, signature))
        assertArrayEquals(signature, ed25519.sign(rfcSeed, data))
    }

    @Test
    fun matches_the_rfc_8032_test_vectors() {
        RFC_VECTORS.forEach { vector ->
            val signature = ed25519.sign(hex(vector.seed), hex(vector.message))
            assertEquals(vector.signature, signature.toHex())
            assertTrue(ed25519.verify(hex(vector.publicKey), hex(vector.message), signature))
        }
    }

    @Test
    fun rejects_the_wrong_key_data_and_every_changed_signature_byte() {
        val pair = ed25519.generateKey()
        val other = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        assertFalse(ed25519.verify(other.publicKeyBytes, data, signature))
        assertFalse(ed25519.verify(pair.publicKeyBytes, data.tampered(), signature))
        signature.indices.forEach {
            assertFalse("byte $it", ed25519.verify(pair.publicKeyBytes, data, signature.withByteFlipped(it)))
        }
    }

    @Test
    fun rejects_signatures_of_the_wrong_shape_with_false() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        listOf(ByteArray(0), signature.copyOf(63), signature + 0, ByteArray(64)).forEach {
            assertFalse(ed25519.verify(pair.publicKeyBytes, data, it))
        }
    }

    @Test
    fun rejects_a_signature_with_s_not_smaller_than_the_group_order() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        val s = BigInteger(1, signature.copyOfRange(32, 64).reversedArray())
        // S + L is the same number modulo L, so a verifier that skips the range check accepts it.
        val malleable = signature.copyOfRange(0, 32) + littleEndian32(s + order)
        assertFalse(ed25519.verify(pair.publicKeyBytes, data, malleable))
        val equalToOrder = signature.copyOfRange(0, 32) + littleEndian32(order)
        assertFalse(ed25519.verify(pair.publicKeyBytes, data, equalToOrder))
    }

    @Test
    fun rejects_a_signature_whose_r_is_a_small_order_point() {
        val pair = ed25519.generateKey()
        val signature = ed25519.sign(pair.privateKeyBytes, data)
        SMALL_ORDER_POINTS.forEach {
            val forged = hex(it) + signature.copyOfRange(32, 64)
            assertFalse(it, ed25519.verify(pair.publicKeyBytes, data, forged))
        }
    }

    @Test
    fun rejects_public_keys_that_are_not_safe() {
        val signature = ed25519.sign(rfcSeed, data)
        // A valid point is accepted as a key, even when the signature does not match it.
        assertFalse(ed25519.verify(hex(ON_CURVE_POINT), data, signature))

        listOf(ByteArray(0), ByteArray(31), ByteArray(33), ByteArray(44)).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(it, data, signature) }
        }
        SMALL_ORDER_POINTS.forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(hex(it), data, signature) }
        }
        listOf(OFF_CURVE_POINT, NON_CANONICAL_POINT).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(hex(it), data, signature) }
        }
    }

    @Test
    fun reports_bad_input_with_codes() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.sign(ByteArray(31), data) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.sign(ByteArray(64), data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ed25519.sign(rfcSeed, ByteArray(16 * 1024 * 1024 + 1)) }
    }

    private companion object {
        class Vector(
            val seed: String,
            val publicKey: String,
            val message: String,
            val signature: String,
        )

        /** RFC 8032, section 7.1, tests 1 and 2. */
        val RFC_VECTORS =
            listOf(
                Vector(
                    seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                    publicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                    message = "",
                    signature =
                        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                ),
                Vector(
                    seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                    publicKey = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                    message = "72",
                    signature =
                        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                ),
            )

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
