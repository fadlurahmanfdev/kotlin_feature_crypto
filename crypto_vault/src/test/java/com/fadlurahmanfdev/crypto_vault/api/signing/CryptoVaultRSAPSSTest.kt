package com.fadlurahmanfdev.crypto_vault.api.signing

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.api.RsaTestKeys
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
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
    private val data = "sample".toByteArray()

    private fun jdkPss() =
        Signature.getInstance("RSASSA-PSS").apply {
            setParameter(PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1))
        }

    private fun ByteArray.tampered(index: Int = lastIndex) = copyOf().also { it[index] = (it[index] + 1).toByte() }

    @Test
    fun signs_and_verifies_with_the_default_size_of_3072_bits() {
        val pair = RsaTestKeys.key3072
        val signature = pss.sign(pair.privateKeyBytes, data)

        assertEquals(384, signature.size)
        assertTrue(pss.verify(pair.publicKeyBytes, data, signature))
    }

    @Test
    fun signs_and_verifies_with_each_key_size() {
        for (bits in listOf(2048, 4096)) {
            val pair = pss.generateKey(bits)
            val signature = pss.sign(pair.privateKeyBytes, data)
            assertEquals(bits / 8, signature.size)
            assertTrue(pss.verify(pair.publicKeyBytes, data, signature))
        }
    }

    @Test
    fun two_signatures_of_the_same_message_differ_and_both_verify() {
        val first = pss.sign(key.privateKeyBytes, data)
        val second = pss.sign(key.privateKeyBytes, data)

        assertFalse(first.contentEquals(second))
        assertTrue(pss.verify(key.publicKeyBytes, data, first))
        assertTrue(pss.verify(key.publicKeyBytes, data, second))
    }

    @Test
    fun a_jdk_verifier_accepts_the_signature() {
        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(key.publicKeyBytes))
        val signature = pss.sign(key.privateKeyBytes, data)

        val ok =
            jdkPss().run {
                initVerify(publicKey)
                update(data)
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
                update(data)
                sign()
            }

        assertTrue(pss.verify(key.publicKeyBytes, data, signature))
    }

    @Test
    fun verify_is_false_for_everything_that_was_not_signed() {
        val signature = pss.sign(key.privateKeyBytes, data)
        val other = RsaTestKeys.otherKey2048

        assertFalse(pss.verify(other.publicKeyBytes, data, signature))
        assertFalse(pss.verify(key.publicKeyBytes, "other".toByteArray(), signature))
        assertFalse(pss.verify(key.publicKeyBytes, data, signature.tampered()))
        assertFalse(pss.verify(key.publicKeyBytes, data, signature.tampered(0)))
        assertFalse(pss.verify(key.publicKeyBytes, data, signature.copyOf(signature.size - 1)))
        assertFalse(pss.verify(key.publicKeyBytes, data, signature + 0))
        assertFalse(pss.verify(key.publicKeyBytes, data, ByteArray(0)))
        assertFalse(pss.verify(key.publicKeyBytes, data, ByteArray(256)))
    }

    @Test
    fun a_pkcs1_v15_signature_is_not_accepted() {
        val privateKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(key.privateKeyBytes))
        val v15 =
            Signature.getInstance("SHA256withRSA").run {
                initSign(privateKey)
                update(data)
                sign()
            }

        assertEquals(256, v15.size)
        assertFalse(pss.verify(key.publicKeyBytes, data, v15))
    }

    @Test
    fun rejects_too_much_data() {
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            pss.sign(key.privateKeyBytes, ByteArray(16 * 1024 * 1024 + 1))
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
        val signature = pss.sign(key.privateKeyBytes, data)

        val badPublicKeys =
            listOf(ByteArray(0), ByteArray(3), ec.public.encoded, small.public.encoded, wrongExponent, tooBig)
        for (bad in badPublicKeys) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { pss.verify(bad, data, signature) }
        }
        for (bad in listOf(ByteArray(0), key.publicKeyBytes, ec.private.encoded, small.private.encoded)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { pss.sign(bad, data) }
        }
    }
}
