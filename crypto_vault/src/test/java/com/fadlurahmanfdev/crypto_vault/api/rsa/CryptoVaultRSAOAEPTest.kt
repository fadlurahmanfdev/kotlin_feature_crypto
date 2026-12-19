package com.fadlurahmanfdev.crypto_vault.api.rsa

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.api.rsa.RsaTestKeys.withByteChanged
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

class CryptoVaultRSAOAEPTest {
    private val rsa = CryptoVaultRSAOAEP.create()
    private val key = RsaTestKeys.key2048
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/key-17".toByteArray()

    /** The contract, written here on purpose and not with the library code. */
    private fun oaep() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun boundAad(
        wrapped: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        val fields = listOf("crypto_vault/rsa-oaep/v1".toByteArray(), wrapped, aad)
        val buffer = ByteBuffer.allocate(fields.sumOf { 4 + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

    private fun javaKeys(pair: com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair) =
        KeyFactory.getInstance("RSA").let {
            it.generatePrivate(PKCS8EncodedKeySpec(pair.privateKeyBytes)) to
                it.generatePublic(X509EncodedKeySpec(pair.publicKeyBytes))
        }

    private fun assertOpenFails(
        privateKey: ByteArray = key.privateKeyBytes,
        payload: ByteArray,
        aad: ByteArray = this.aad,
    ): CryptoVaultException {
        val error = assertThrows(CryptoVaultException::class.java) { rsa.decrypt(privateKey, payload, aad) }
        assertEquals(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, error.code)
        return error
    }

    @Test
    fun encrypts_and_decrypts_with_the_default_size_of_3072_bits() {
        val pair = RsaTestKeys.key3072
        val payload = rsa.encrypt(pair.publicKeyBytes, data, aad)

        // version + wrapped key (384) + AES version + nonce + cipher text + tag
        assertEquals(1 + 384 + 1 + 12 + data.size + 16, payload.size)
        assertArrayEquals(data, rsa.decrypt(pair.privateKeyBytes, payload, aad))
    }

    @Test
    fun works_with_every_allowed_key_size() {
        for (bits in listOf(2048, 4096)) {
            val pair = rsa.generateKey(bits)
            assertArrayEquals(data, rsa.decrypt(pair.privateKeyBytes, rsa.encrypt(pair.publicKeyBytes, data, aad), aad))
        }
    }

    @Test
    fun rejects_a_key_size_that_is_not_allowed() {
        for (bits in listOf(0, 1024, 2047, 3000, 8192)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY_SIZE) { rsa.generateKey(bits) }
        }
    }

    @Test
    fun makes_a_new_key_and_a_new_wrap_for_every_message() {
        val first = rsa.encrypt(key.publicKeyBytes, data, aad)
        val second = rsa.encrypt(key.publicKeyBytes, data, aad)

        assertFalse(first.contentEquals(second))
        assertFalse(first.copyOfRange(1, 257).contentEquals(second.copyOfRange(1, 257)))
    }

    @Test
    fun encrypts_empty_data_and_data_larger_than_the_oaep_limit() {
        val big = ByteArray(100_000).also { SecureRandom().nextBytes(it) }

        val empty = rsa.encrypt(key.publicKeyBytes, ByteArray(0), aad)
        assertArrayEquals(ByteArray(0), rsa.decrypt(key.privateKeyBytes, empty, aad))
        assertArrayEquals(big, rsa.decrypt(key.privateKeyBytes, rsa.encrypt(key.publicKeyBytes, big, aad), aad))
    }

    @Test
    fun a_java_recipient_can_open_the_payload() {
        val (privateKey, _) = javaKeys(key)
        val payload = rsa.encrypt(key.publicKeyBytes, data, aad)

        val wrapped = payload.copyOfRange(1, 1 + 256)
        val sealed = payload.copyOfRange(1 + 256, payload.size)
        val aesKey =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.DECRYPT_MODE, privateKey, oaep())
                doFinal(wrapped)
            }
        val plain =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, sealed, 1, 12))
                updateAAD(boundAad(wrapped, aad))
                doFinal(sealed, 13, sealed.size - 13)
            }

        assertEquals(1, payload[0].toInt())
        assertEquals(1, sealed[0].toInt())
        assertEquals(32, aesKey.size)
        assertArrayEquals(data, plain)
    }

    @Test
    fun a_java_sender_can_make_a_payload_that_the_library_opens() {
        val (_, publicKey) = javaKeys(key)
        val aesKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val wrapped =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.ENCRYPT_MODE, publicKey, oaep())
                doFinal(aesKey)
            }
        val cipherText =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, nonce))
                updateAAD(boundAad(wrapped, aad))
                doFinal(data)
            }
        val payload = byteArrayOf(1) + wrapped + byteArrayOf(1) + nonce + cipherText

        assertArrayEquals(data, rsa.decrypt(key.privateKeyBytes, payload, aad))
    }

    @Test
    fun every_failure_gives_the_same_error_and_message() {
        val payload = rsa.encrypt(key.publicKeyBytes, data, aad)
        val other = RsaTestKeys.otherKey2048
        val cases =
            mapOf(
                "wrong key" to { assertOpenFails(other.privateKeyBytes, payload) },
                "wrong aad" to { assertOpenFails(payload = payload, aad = "other".toByteArray()) },
                "empty payload" to { assertOpenFails(payload = ByteArray(0)) },
                "truncated" to { assertOpenFails(payload = payload.copyOf(payload.size - 1)) },
                "short wrapped key" to { assertOpenFails(payload = payload.copyOf(100)) },
                "extended" to { assertOpenFails(payload = payload + 0) },
                "unknown version" to { assertOpenFails(payload = payload.copyOf().also { it[0] = 2 }) },
                "changed wrapped key" to { assertOpenFails(payload = payload.withByteChanged(100)) },
                "changed AES part" to { assertOpenFails(payload = payload.withByteChanged(payload.lastIndex)) },
                "changed AES nonce" to { assertOpenFails(payload = payload.withByteChanged(259)) },
            )

        val messages = cases.map { (name, run) -> name to run().message }.toMap()
        assertEquals(1, messages.values.toSet().size)
    }

    @Test
    fun a_wrapped_key_of_the_wrong_length_gives_the_same_error() {
        val (_, publicKey) = javaKeys(key)
        val shortKey = ByteArray(16)
        val wrapped =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(Cipher.ENCRYPT_MODE, publicKey, oaep())
                doFinal(shortKey)
            }
        val payload = byteArrayOf(1) + wrapped + byteArrayOf(1) + ByteArray(12) + ByteArray(16)

        assertOpenFails(payload = payload)
    }

    @Test
    fun a_wrapped_key_made_with_another_oaep_hash_is_not_opened() {
        val (_, publicKey) = javaKeys(key)
        val wrapped =
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").run {
                init(
                    Cipher.ENCRYPT_MODE,
                    publicKey,
                    OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT),
                )
                doFinal(ByteArray(32))
            }

        assertOpenFails(payload = byteArrayOf(1) + wrapped + byteArrayOf(1) + ByteArray(12) + ByteArray(16))
    }

    @Test
    fun a_payload_for_a_3072_bit_key_is_not_opened_by_a_2048_bit_key() {
        val payload = rsa.encrypt(RsaTestKeys.key3072.publicKeyBytes, data, aad)

        assertOpenFails(payload = payload)
    }

    @Test
    fun rejects_an_empty_aad_and_too_much_data() {
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { rsa.encrypt(key.publicKeyBytes, data, ByteArray(0)) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            rsa.decrypt(key.privateKeyBytes, ByteArray(500), ByteArray(0))
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            rsa.encrypt(key.publicKeyBytes, ByteArray(16 * 1024 * 1024 + 1), aad)
        }
    }

    @Test
    fun rejects_a_public_key_that_is_not_valid() {
        val generator = KeyPairGenerator.getInstance("RSA")
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val tooSmall = generator.apply { initialize(1024) }.generateKeyPair().public.encoded
        val wrongExponent = RsaTestKeys.withExponent3(key.publicKeyBytes)
        val tooBig = RsaTestKeys.tooBigPublicKey()

        for (bad in listOf(ByteArray(0), ByteArray(3), ec.public.encoded, tooSmall, wrongExponent, tooBig)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { rsa.encrypt(bad, data, aad) }
        }
    }

    @Test
    fun rejects_a_private_key_that_is_not_valid() {
        val ec = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val tooSmall = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().private.encoded
        val payload = rsa.encrypt(key.publicKeyBytes, data, aad)

        for (bad in listOf(ByteArray(0), key.publicKeyBytes, ec.private.encoded, tooSmall)) {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { rsa.decrypt(bad, payload, aad) }
        }
    }
}
