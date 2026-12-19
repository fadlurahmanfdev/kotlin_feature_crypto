package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * RSA key transport with a fresh AES key. The payload is
 * `| version (1) | wrapped key (modulus size) | AES payload |`.
 *
 * The AES key is 32 random bytes. It is wrapped with RSA-OAEP, SHA-256, MGF1 with SHA-1 (the only MGF1 digest
 * that every Android Keystore accepts) and an empty label. The data is sealed with [AesAead], and the AES
 * `aad` is `label | wrapped key | caller aad`, so the data is tied to its wrapped key. Software and Keystore
 * keys share this code.
 *
 * Any failure to open a payload ends in the same exception, so a caller cannot tell which check failed.
 */
internal object RsaOaepOps {
    const val VERSION: Byte = 1
    private const val VERSION_BYTES = 1
    private const val AES_KEY_BYTES = 32
    private const val TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private const val LABEL = "crypto_vault/rsa-oaep/v1"
    private const val OPEN_FAILED = "Failed to decrypt with RSA"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.UTF_8)
    private val random = SecureRandom()

    fun encrypt(
        publicKey: RSAPublicKey,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        requireAad(aadBytes)
        val keyBytes = ByteArray(AES_KEY_BYTES).also { random.nextBytes(it) }
        try {
            val wrappedKey = wrap(publicKey, keyBytes)
            val sealed = AesAead.seal(SecretKeySpec(keyBytes, "AES"), plainTextBytes, boundAad(wrappedKey, aadBytes))
            return byteArrayOf(VERSION) + wrappedKey + sealed
        } finally {
            keyBytes.fill(0)
        }
    }

    /**
     * A wrong key, a wrong [aadBytes], a changed byte, a wrong length and an unknown version all give the same
     * [CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED]. A key that cannot be used right now (invalidated, or the
     * user must authenticate) is not hidden: that does not depend on the payload.
     *
     * [modulusBytes] is the size of the modulus of [privateKey]. The caught causes are dropped on purpose,
     * because they would tell which check failed.
     */
    @Suppress("SwallowedException")
    fun decrypt(
        privateKey: PrivateKey,
        modulusBytes: Int,
        payloadBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        requireAad(aadBytes)
        requireShape(payloadBytes, modulusBytes)
        val wrappedKey = payloadBytes.copyOfRange(VERSION_BYTES, VERSION_BYTES + modulusBytes)
        val sealed = payloadBytes.copyOfRange(VERSION_BYTES + modulusBytes, payloadBytes.size)
        var keyBytes: ByteArray? = null
        try {
            keyBytes = unwrap(privateKey, wrappedKey).also { requireKeyLength(it) }
            return AesAead.open(SecretKeySpec(keyBytes, "AES"), sealed, boundAad(wrappedKey, aadBytes))
        } catch (e: CryptoVaultException) {
            // AES says "AES" in its message. Only one message may leave, whichever check failed.
            throw if (e.code == CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) openFailed() else e
        } catch (e: Exception) {
            throw if (isKeyStateFailure(e)) e else openFailed()
        } finally {
            keyBytes?.fill(0)
        }
    }

    private fun requireShape(
        payloadBytes: ByteArray,
        modulusBytes: Int,
    ) {
        if (payloadBytes.size < VERSION_BYTES + modulusBytes + AesAead.OVERHEAD_BYTES || payloadBytes[0] != VERSION) {
            throw openFailed()
        }
    }

    private fun requireKeyLength(keyBytes: ByteArray) {
        if (keyBytes.size != AES_KEY_BYTES) throw openFailed()
    }

    private fun wrap(
        publicKey: RSAPublicKey,
        keyBytes: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec())
        return cipher.doFinal(keyBytes)
    }

    private fun unwrap(
        privateKey: PrivateKey,
        wrappedKey: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepSpec())
        return cipher.doFinal(wrappedKey)
    }

    private fun oaepSpec() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun boundAad(
        wrappedKey: ByteArray,
        aadBytes: ByteArray,
    ) = LengthPrefixed.build(LABEL_BYTES, wrappedKey, aadBytes)

    private fun requireAad(aadBytes: ByteArray) {
        if (aadBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "aadBytes must not be empty")
        }
    }

    private fun openFailed() = CryptoVaultException(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, OPEN_FAILED)
}
