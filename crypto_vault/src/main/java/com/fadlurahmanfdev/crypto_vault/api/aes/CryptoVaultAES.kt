package com.fadlurahmanfdev.crypto_vault.api.aes

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AesAead
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM with a key held by the caller. Prefer [CryptoVaultAESAndroidKeyStore] when the key can stay
 * on the device.
 *
 * Every call to [encrypt] returns one payload: `| nonce (12) | cipher text | tag (16) |`, which any
 * AES-256-GCM library can open. The nonce is made for you and is never reused. [decrypt] takes the whole
 * payload. A version or a key ID in front of it is your own contract: add it in your app if you need one.
 *
 * Rules to follow:
 * - Use one key for one purpose only.
 * - Never use a password as a key. Derive a key from it first.
 * - A random 96-bit nonce is safe for about 2^32 messages per key. Count your messages and change the key
 *   before that. This class cannot count them for you.
 * - One message holds at most 16 MiB. Split bigger data into chunks, and put the chunk index and a
 *   "last chunk" flag into the `aadBytes` of each chunk.
 * - Wipe your own key and plain text buffers with `fill(0)` when you are done. This class keeps no copy,
 *   but the JCA key object it makes for one call cannot be cleared.
 */
class CryptoVaultAES private constructor() {
    companion object {
        private const val KEY_BYTES = 32

        /** Creates a vault. */
        fun create(): CryptoVaultAES = CryptoVaultAES()
    }

    /** Returns 32 random bytes, which is an AES-256 key. */
    fun generateKey(): ByteArray =
        vaultCall("generate an AES key") {
            ByteArray(KEY_BYTES).also { SecureRandom().nextBytes(it) }
        }

    /**
     * Encrypts [plainTextBytes] with [keyBytes] and returns the payload.
     *
     * @param keyBytes 32 bytes. Otherwise `INVALID_KEY`.
     * @param plainTextBytes at most 16 MiB. Otherwise `INVALID_ARGUMENT`.
     * @param aadBytes optional, empty by default. Context that your app chooses to say what the message is
     *   for, such as `"com.example.notes/v1/note/42"`. It is authenticated, not encrypted, and it is not
     *   stored in the payload, but [decrypt] needs the same bytes. A payload made for one `aadBytes` cannot be
     *   opened with another. Using a different one for every flow is the safe use, and it is your contract.
     */
    fun encrypt(
        keyBytes: ByteArray,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray = vaultCall("encrypt with AES") { AesAead.seal(secretKey(keyBytes), plainTextBytes, aadBytes) }

    /**
     * Opens a payload from [encrypt] and returns the plain text.
     *
     * Throws `INTEGRITY_CHECK_FAILED`, always with the same message, when the payload is too short or too
     * long, was changed, or when [keyBytes] or [aadBytes] differ from the ones used to encrypt.
     * Never use the result of a failed call: there is none.
     */
    fun decrypt(
        keyBytes: ByteArray,
        payloadBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray = vaultCall("decrypt with AES") { AesAead.open(secretKey(keyBytes), payloadBytes, aadBytes) }

    private fun secretKey(keyBytes: ByteArray): SecretKeySpec {
        if (keyBytes.size != KEY_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY,
                "AES key must be $KEY_BYTES bytes, but was ${keyBytes.size}",
            )
        }
        return SecretKeySpec(keyBytes, "AES")
    }
}
