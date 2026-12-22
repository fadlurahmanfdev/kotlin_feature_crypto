package com.fadlurahmanfdev.crypto_vault.api.unknown.rsa

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.RsaTestKeys.withByteChanged
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

class CryptoVaultRSAOAEPTest {
    private val rsa = CryptoVaultRSAOAEP.create()
    private val key = RsaTestKeys.key2048
    private val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** The scheme, written here on purpose and not with the library code. */
    private fun oaep() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun javaKeys(pair: com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair) =
        KeyFactory.getInstance("RSA").let {
            it.generatePrivate(PKCS8EncodedKeySpec(pair.privateKeyBytes)) to
                it.generatePublic(X509EncodedKeySpec(pair.publicKeyBytes))
        }

    private fun assertUnwrapFails(
        privateKey: ByteArray = key.privateKeyBytes,
        wrapped: ByteArray,
    ): CryptoVaultException {
        val error = assertThrows(CryptoVaultException::class.java) { rsa.unwrapKey(privateKey, wrapped) }
        assertEquals(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, error.code)
        return error
    }

    @Test
    fun wraps_and_unwraps_with_the_default_size_of_3072_bits() {
        val pair = RsaTestKeys.key3072
        val wrapped = rsa.wrapKey(pair.publicKeyBytes, secret)

        assertEquals(384, wrapped.size)
        assertArrayEquals(secret, rsa.unwrapKey(pair.privateKeyBytes, wrapped))
    }

    @Test
    fun works_with_every_allowed_key_size() {
        for (bits in listOf(2048, 4096)) {
            val pair = rsa.generateKey(bits)
            val wrapped = rsa.wrapKey(pair.publicKeyBytes, secret)
            assertEquals(bits / 8, wrapped.size)
            assertArrayEquals(secret, rsa.unwrapKey(pair.privateKeyBytes, wrapped))
        }
    }

    @Test
    fun rejects_a_key_size_that_is_not_allowed() {
        for (bits in listOf(0, 1024, 2047, 3000, 8192)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY_SIZE) { rsa.generateKey(bits) }
        }
    }

    @Test
    fun two_wraps_of_the_same_secret_differ_and_both_unwrap() {
        val first = rsa.wrapKey(key.publicKeyBytes, secret)
        val second = rsa.wrapKey(key.publicKeyBytes, secret)

        assertFalse(first.contentEquals(second))
        assertArrayEquals(secret, rsa.unwrapKey(key.privateKeyBytes, first))
        assertArrayEquals(secret, rsa.unwrapKey(key.privateKeyBytes, second))
    }

    @Test
    fun wraps_up_to_the_oaep_limit_and_not_more() {
        val limit2048 = ByteArray(190) { 7 }
        assertArrayEquals(limit2048, rsa.unwrapKey(key.privateKeyBytes, rsa.wrapKey(key.publicKeyBytes, limit2048)))
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { rsa.wrapKey(key.publicKeyBytes, ByteArray(191)) }

        val pair = RsaTestKeys.key3072
        val limit3072 = ByteArray(318) { 7 }
        assertArrayEquals(limit3072, rsa.unwrapKey(pair.privateKeyBytes, rsa.wrapKey(pair.publicKeyBytes, limit3072)))
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { rsa.wrapKey(pair.publicKeyBytes, ByteArray(319)) }
    }

    @Test
    fun a_java_recipient_can_unwrap() {
        val (privateKey, _) = javaKeys(key)
        val wrapped = rsa.wrapKey(key.publicKeyBytes, secret)

        val opened =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.DECRYPT_MODE, privateKey, oaep())
                doFinal(wrapped)
            }

        assertArrayEquals(secret, opened)
    }

    @Test
    fun a_java_sender_can_wrap_for_the_library() {
        val (_, publicKey) = javaKeys(key)
        val wrapped =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.ENCRYPT_MODE, publicKey, oaep())
                doFinal(secret)
            }

        assertArrayEquals(secret, rsa.unwrapKey(key.privateKeyBytes, wrapped))
    }

    @Test
    fun every_failure_gives_the_same_error_and_message() {
        val wrapped = rsa.wrapKey(key.publicKeyBytes, secret)
        val cases =
            mapOf(
                "wrong key" to { assertUnwrapFails(RsaTestKeys.otherKey2048.privateKeyBytes, wrapped) },
                "empty" to { assertUnwrapFails(wrapped = ByteArray(0)) },
                "truncated" to { assertUnwrapFails(wrapped = wrapped.copyOf(wrapped.size - 1)) },
                "extended" to { assertUnwrapFails(wrapped = wrapped + 0) },
                "changed first byte" to { assertUnwrapFails(wrapped = wrapped.withByteChanged(0)) },
                "changed last byte" to { assertUnwrapFails(wrapped = wrapped.withByteChanged(wrapped.lastIndex)) },
                "all zero" to { assertUnwrapFails(wrapped = ByteArray(wrapped.size)) },
            )

        val messages = cases.map { (name, run) -> name to run().message }.toMap()
        assertEquals(1, messages.values.toSet().size)
    }

    @Test
    fun bytes_wrapped_with_another_oaep_hash_are_not_unwrapped() {
        val (_, publicKey) = javaKeys(key)
        val wrapped =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(
                    Cipher.ENCRYPT_MODE,
                    publicKey,
                    OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT),
                )
                doFinal(secret)
            }

        assertUnwrapFails(wrapped = wrapped)
    }

    @Test
    fun bytes_wrapped_for_a_3072_bit_key_are_not_unwrapped_by_a_2048_bit_key() {
        assertUnwrapFails(wrapped = rsa.wrapKey(RsaTestKeys.key3072.publicKeyBytes, secret))
    }

    @Test
    fun rejects_a_public_key_that_is_not_valid() {
        val generator = KeyPairGenerator.getInstance("RSA")
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val tooSmall = generator.apply { initialize(1024) }.generateKeyPair().public.encoded
        val wrongExponent = RsaTestKeys.withExponent3(key.publicKeyBytes)
        val tooBig = RsaTestKeys.tooBigPublicKey()

        for (bad in listOf(ByteArray(0), ByteArray(3), ec.public.encoded, tooSmall, wrongExponent, tooBig)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { rsa.wrapKey(bad, secret) }
        }
    }

    @Test
    fun rejects_a_private_key_that_is_not_valid() {
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val tooSmall = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().private.encoded
        val wrapped = rsa.wrapKey(key.publicKeyBytes, secret)

        for (bad in listOf(ByteArray(0), key.publicKeyBytes, ec.private.encoded, tooSmall)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { rsa.unwrapKey(bad, wrapped) }
        }
    }
}
