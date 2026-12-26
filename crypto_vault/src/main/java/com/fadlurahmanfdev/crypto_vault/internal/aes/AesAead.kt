package com.fadlurahmanfdev.crypto_vault.internal.aes

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.isKeyStateFailure
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.SecretKey

/**
 * The payload format shared by every public AES class: `| nonce (12) | cipher text (n) | tag (16) |`. It is
 * what any AES-256-GCM library produces and reads with a 12-byte nonce and a 16-byte tag. A version or a key
 * ID is the caller's contract and is not added here.
 *
 * Any failure to open a payload ends in the same exception, so a caller cannot tell which check failed.
 */
internal object AesAead {
    const val OVERHEAD_BYTES = AesCipher.IV_BYTES + AesCipher.TAG_BYTES

    /** GCM allows far more, but one message this big is a sign that the data should be split into chunks. */
    const val MAX_PLAIN_TEXT_BYTES = 16 * 1024 * 1024

    private const val MAX_CAUSE_DEPTH = 8
    private const val OPEN_FAILED = "Failed to decrypt with AES"

    fun seal(
        key: SecretKey,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray {
        requireSealSize(plainTextBytes)
        return seal(AesCipher.encryptor(key), plainTextBytes, aadBytes)
    }

    fun requireSealSize(plainTextBytes: ByteArray) {
        if (plainTextBytes.size > MAX_PLAIN_TEXT_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Plain text is ${plainTextBytes.size} bytes, but one message can hold at most " +
                    "$MAX_PLAIN_TEXT_BYTES. Split the data into chunks.",
            )
        }
    }

    /** Finishes a cipher from [AesCipher.encryptor]. Call [requireSealSize] first. */
    fun seal(
        cipher: Cipher,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        val encrypted = AesCipher.encrypt(cipher, plainTextBytes, aadBytes)
        if (encrypted.ivBytes.size != AesCipher.IV_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.UNKNOWN,
                "The cipher made a ${encrypted.ivBytes.size}-byte nonce, but 12 bytes are required",
            )
        }
        return ByteBuffer.allocate(encrypted.ivBytes.size + encrypted.encryptedBytes.size)
            .put(encrypted.ivBytes)
            .put(encrypted.encryptedBytes)
            .array()
    }

    /**
     * A wrong key, a wrong [aadBytes], a changed byte and a payload that is too short or too long all give the
     * same [CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED]. Keystore problems, such as a missing key or a
     * user who is not authenticated, are not hidden: they do not depend on the payload.
     */
    fun open(
        key: SecretKey,
        payloadBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray = open(opener(key, payloadBytes), payloadBytes, aadBytes)

    /** A cipher that is ready to open [payloadBytes], with the nonce taken from it. */
    fun opener(
        key: SecretKey,
        payloadBytes: ByteArray,
    ): Cipher {
        if (!isWellFormed(payloadBytes)) throw openFailed()
        return AesCipher.decryptor(key, payloadBytes.copyOfRange(0, AesCipher.IV_BYTES))
    }

    /**
     * Finishes a cipher from [opener] for the same [payloadBytes]. The caught cause is dropped on purpose,
     * because it would tell which check failed.
     */
    @Suppress("SwallowedException")
    fun open(
        cipher: Cipher,
        payloadBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray =
        try {
            AesCipher.finish(cipher, payloadBytes.copyOfRange(AesCipher.IV_BYTES, payloadBytes.size), aadBytes)
        } catch (e: GeneralSecurityException) {
            // Keystore can wrap "authenticate first" or "key invalidated" in the same exception as bad data.
            throw if (isBadData(e)) openFailed() else e
        }

    private fun isWellFormed(payloadBytes: ByteArray): Boolean =
        payloadBytes.size in OVERHEAD_BYTES..(OVERHEAD_BYTES + MAX_PLAIN_TEXT_BYTES)

    /** Keystore often wraps the real reason inside a generic JCA exception. */
    fun isBadData(error: Throwable): Boolean =
        !isKeyStateFailure(error) &&
            generateSequence(error) { it.cause }
                .take(MAX_CAUSE_DEPTH)
                .any { it is BadPaddingException || it is IllegalBlockSizeException }

    private fun openFailed() = CryptoVaultException(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, OPEN_FAILED)
}
