package com.fadlurahmanfdev.crypto_vault.api.encryption

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.aes.AesAead
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM with a key held by the caller. Prefer [CryptoVaultAESAndroidKeyStore] when the key can stay
 * on the device.
 *
 * What this class does (flow):
 * - Uses AES-256-GCM with a 12-byte nonce and a 16-byte tag. Nothing else can be chosen.
 * - Makes a new random nonce for every [encrypt] and never takes one from you.
 * - Returns one payload, `| nonce (12) | cipher text | tag (16) |`, which any AES-256-GCM library can open.
 *   It adds no version, key ID or label.
 * - Authenticates the `aadBytes` you pass, as they are.
 * - Refuses a key that is not 32 bytes and a plain text over 16 MiB.
 * - Gives the same `INTEGRITY_CHECK_FAILED` for every payload it cannot open, and never returns part of the
 *   plain text.
 *
 * Your app decides (contract):
 * - What `aadBytes` holds, such as a label for the flow, a key ID and a record ID. Both sides pass the same
 *   bytes, and a different value for every flow is the safe use.
 * - How the payload is packed: a version or a key ID in front of it is yours to add.
 * - How many messages one key may protect. A random 96-bit nonce is safe for about 2^32 messages per key. This
 *   class cannot count them, so count them and change the key before that.
 * - How big data is split. Put the chunk index and a "last chunk" flag into the `aadBytes` of each chunk.
 * - Where keys come from. Use one key for one purpose only, and never use a password as a key: derive a key
 *   from it first.
 * - Wiping your own key and plain text buffers with `fill(0)`. This class keeps no copy, but the JCA key
 *   object it makes for one call cannot be cleared.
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
