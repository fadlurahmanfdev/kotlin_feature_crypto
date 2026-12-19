package com.fadlurahmanfdev.crypto_vault.api.rsa

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.PSSParameterSpec
import java.security.spec.X509EncodedKeySpec

class CryptoVaultRSAPSSTest {
    private val pss = CryptoVaultRSAPSS.create()
    private val key = RsaTestKeys.key2048
    private val context = "crypto_vault/test/v1/login-42".toByteArray()
    private val data = "sample".toByteArray()

    /** The signed message and the parameters, written here on purpose and not with the library code. */
    private fun message(
        context: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val fields = listOf("crypto_vault/rsa-pss/v1".toByteArray(), context, data)
        val buffer = ByteBuffer.allocate(fields.sumOf { 4 + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

    private fun jdkPss() =
        Signature.getInstance("RSASSA-PSS").apply {
            setParameter(PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1))
        }

    private fun ByteArray.tampered(index: Int = lastIndex) = copyOf().also { it[index] = (it[index] + 1).toByte() }

    @Test
    fun signs_and_verifies_with_the_default_size_of_3072_bits() {
        val pair = RsaTestKeys.key3072
        val signature = pss.sign(pair.privateKeyBytes, context, data)

        assertEquals(384, signature.size)
        assertTrue(pss.verify(pair.publicKeyBytes, context, data, signature))
    }

    @Test
    fun signs_and_verifies_with_each_key_size() {
        for (bits in listOf(2048, 4096)) {
            val pair = pss.generateKey(bits)
            val signature = pss.sign(pair.privateKeyBytes, context, data)
            assertEquals(bits / 8, signature.size)
            assertTrue(pss.verify(pair.publicKeyBytes, context, data, signature))
        }
    }

    @Test
    fun two_signatures_of_the_same_message_differ_and_both_verify() {
        val first = pss.sign(key.privateKeyBytes, context, data)
        val second = pss.sign(key.privateKeyBytes, context, data)

        assertFalse(first.contentEquals(second))
        assertTrue(pss.verify(key.publicKeyBytes, context, data, first))
        assertTrue(pss.verify(key.publicKeyBytes, context, data, second))
    }

    @Test
    fun a_jdk_verifier_accepts_the_signature_of_the_contract() {
        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(key.publicKeyBytes))
        val signature = pss.sign(key.privateKeyBytes, context, data)

        val ok =
            jdkPss().run {
                initVerify(publicKey)
                update(message(context, data))
                verify(signature)
            }

        assertTrue(ok)
    }

    @Test
    fun the_library_accepts_a_signature_made_by_a_jdk_signer() {
        val privateKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(key.privateKeyBytes))
        val signature =
            jdkPss().run {
                initSign(privateKey)
                update(message(context, data))
                sign()
            }

        assertTrue(pss.verify(key.publicKeyBytes, context, data, signature))
    }

    @Test
    fun verify_is_false_for_everything_that_was_not_signed() {
        val signature = pss.sign(key.privateKeyBytes, context, data)
        val other = RsaTestKeys.otherKey2048

        assertFalse(pss.verify(other.publicKeyBytes, context, data, signature))
        assertFalse(pss.verify(key.publicKeyBytes, "other".toByteArray(), data, signature))
        assertFalse(pss.verify(key.publicKeyBytes, context, "other".toByteArray(), signature))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, signature.tampered()))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, signature.tampered(0)))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, signature.copyOf(signature.size - 1)))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, signature + 0))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, ByteArray(0)))
        assertFalse(pss.verify(key.publicKeyBytes, context, data, ByteArray(256)))
    }

    @Test
    fun a_pkcs1_v15_signature_is_not_accepted() {
        val privateKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(key.privateKeyBytes))
        val v15 =
            Signature.getInstance("SHA256withRSA").run {
                initSign(privateKey)
                update(message(context, data))
                sign()
            }

        assertEquals(256, v15.size)
        assertFalse(pss.verify(key.publicKeyBytes, context, data, v15))
    }

    @Test
    fun rejects_an_empty_context_and_too_much_data() {
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { pss.sign(key.privateKeyBytes, ByteArray(0), data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            pss.verify(key.publicKeyBytes, ByteArray(0), data, ByteArray(256))
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            pss.sign(key.privateKeyBytes, context, ByteArray(16 * 1024 * 1024 + 1))
        }
    }

    @Test
    fun rejects_a_key_size_that_is_not_allowed() {
        for (bits in listOf(0, 1024, 3000, 8192)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY_SIZE) { pss.generateKey(bits) }
        }
    }

    @Test
    fun rejects_keys_that_are_not_valid() {
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val small = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
        val wrongExponent = RsaTestKeys.withExponent3(key.publicKeyBytes)
        val tooBig = RsaTestKeys.tooBigPublicKey()
        val signature = pss.sign(key.privateKeyBytes, context, data)

        val badPublicKeys =
            listOf(ByteArray(0), ByteArray(3), ec.public.encoded, small.public.encoded, wrongExponent, tooBig)
        for (bad in badPublicKeys) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { pss.verify(bad, context, data, signature) }
        }
        for (bad in listOf(ByteArray(0), key.publicKeyBytes, ec.private.encoded, small.private.encoded)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { pss.sign(bad, context, data) }
        }
    }
}
