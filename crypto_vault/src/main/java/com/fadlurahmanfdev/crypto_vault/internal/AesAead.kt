package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import javax.crypto.BadPaddingException
import javax.crypto.IllegalBlockSizeException
import javax.crypto.SecretKey

/**
 * The payload format shared by every public AES class:
 * `| version (1) | nonce (12) | cipher text (n) | tag (16) |`.
 *
 * Any failure to open a payload ends in the same exception, so a caller cannot tell which check failed.
 */
internal object AesAead {
    const val VERSION: Byte = 1
    const val VERSION_BYTES = 1
    const val OVERHEAD_BYTES = VERSION_BYTES + AesCipher.IV_BYTES + AesCipher.TAG_BYTES

    /** GCM allows far more, but one message this big is a sign that the data should be split into chunks. */
    const val MAX_PLAIN_TEXT_BYTES = 16 * 1024 * 1024

    private const val MAX_CAUSE_DEPTH = 8
    private const val OPEN_FAILED = "Failed to decrypt with AES"

    fun seal(
        key: SecretKey,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        requireAad(aadBytes)
        if (plainTextBytes.size > MAX_PLAIN_TEXT_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Plain text is ${plainTextBytes.size} bytes, but one message can hold at most " +
                    "$MAX_PLAIN_TEXT_BYTES. Split the data into chunks.",
            )
        }
        val encrypted = AesCipher.encrypt(key, plainTextBytes, aadBytes)
        if (encrypted.ivBytes.size != AesCipher.IV_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.UNKNOWN,
                "The cipher made a ${encrypted.ivBytes.size}-byte nonce, but 12 bytes are required",
            )
        }
        return ByteBuffer.allocate(VERSION_BYTES + encrypted.ivBytes.size + encrypted.encryptedBytes.size)
            .put(VERSION)
            .put(encrypted.ivBytes)
            .put(encrypted.encryptedBytes)
            .array()
    }

    /**
     * A wrong key, a wrong [aadBytes], a changed byte, a short payload and an unknown version all give the
     * same [CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED]. Keystore problems, such as a missing key or a
     * user who is not authenticated, are not hidden: they do not depend on the payload.
     *
     * The caught cause is dropped on purpose, because it would tell which check failed.
     */
    @Suppress("SwallowedException")
    fun open(
        key: SecretKey,
        payloadBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        requireAad(aadBytes)
        if (!isWellFormed(payloadBytes)) throw openFailed()
        val ivBytes = payloadBytes.copyOfRange(VERSION_BYTES, VERSION_BYTES + AesCipher.IV_BYTES)
        val encryptedBytes = payloadBytes.copyOfRange(VERSION_BYTES + AesCipher.IV_BYTES, payloadBytes.size)
        try {
            return AesCipher.decrypt(key, encryptedBytes, ivBytes, aadBytes)
        } catch (e: GeneralSecurityException) {
            throw if (isAuthenticationFailure(e)) openFailed() else e
        }
    }

    private fun isWellFormed(payloadBytes: ByteArray): Boolean =
        payloadBytes.size in OVERHEAD_BYTES..(OVERHEAD_BYTES + MAX_PLAIN_TEXT_BYTES) && payloadBytes[0] == VERSION

    private fun requireAad(aadBytes: ByteArray) {
        if (aadBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "aadBytes must not be empty")
        }
    }

    /** Keystore often wraps the real reason inside a generic JCA exception. */
    private fun isAuthenticationFailure(error: Throwable): Boolean =
        generateSequence(error) { it.cause }
            .take(MAX_CAUSE_DEPTH)
            .any { it is BadPaddingException || it is IllegalBlockSizeException }

    private fun openFailed() = CryptoVaultException(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, OPEN_FAILED)
}
