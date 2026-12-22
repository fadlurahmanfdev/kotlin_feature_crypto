package com.fadlurahmanfdev.example.domain.contract

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException

/**
 * How this app packs an AES-256-GCM message. The `/cryptography` AES rules, as one example.
 *
 * ```text
 * payload = | version | key ID length | key ID | nonce (12) | cipher text | tag (16) |
 * aad     = | label | key ID | suite | record ID | extra |
 * ```
 *
 * Crypto Vault returns only `nonce | cipher text | tag`. The header and the `aad` are this app's contract. The
 * `aad` binds the flow, the key and the record, so a payload cannot be moved to another flow or record.
 */
object AeadContract {
    private const val SUITE = "aes-256-gcm"

    /** The `aad`. [extra] holds anything else that must match, such as a chunk index. */
    fun aad(
        label: String,
        keyId: String,
        recordId: String,
        extra: ByteArray = ByteArray(0),
    ): ByteArray = LengthPrefixed.encode(
        label.toByteArray(),
        keyId.toByteArray(),
        SUITE.toByteArray(),
        recordId.toByteArray(),
        extra,
    )

    /** Encrypts [plainText] and puts the header in front. */
    fun seal(
        aes: CryptoVaultAES,
        key: ByteArray,
        keyId: String,
        label: String,
        recordId: String,
        plainText: ByteArray,
        extra: ByteArray = ByteArray(0),
    ): ByteArray = PayloadHeader.write(keyId) + aes.encrypt(key, plainText, aad(label, keyId, recordId, extra))

    /**
     * Opens a payload. Returns null for every failure (short payload, unknown version, other key ID, wrong key,
     * wrong `aad`, changed byte), so the caller cannot tell the reasons apart.
     */
    fun open(
        aes: CryptoVaultAES,
        key: ByteArray,
        keyId: String,
        label: String,
        recordId: String,
        payload: ByteArray,
        extra: ByteArray = ByteArray(0),
    ): ByteArray? {
        val parsed = PayloadHeader.read(payload)
        if (parsed == null || parsed.keyId != keyId) return null
        return try {
            aes.decrypt(key, parsed.body, aad(label, keyId, recordId, extra))
        } catch (_: CryptoVaultException) {
            null
        }
    }

    /** The `extra` bytes of one chunk of a big message: its index and whether it is the last one. */
    fun chunkExtra(
        index: Int,
        isFinal: Boolean,
    ): ByteArray = LengthPrefixed.encode(
        LengthPrefixed.number(index.toLong()),
        byteArrayOf(if (isFinal) 1 else 0),
    )
}

/** Counts the messages sent with one key and refuses to go past a limit the app chose. */
class MessageCounter(
    private val limit: Long = DEFAULT_LIMIT,
) {
    private var count = 0L

    /** How many messages were counted so far. */
    val used: Long get() = count

    /** Counts one message. Throws [IllegalStateException] when [limit] is reached: rotate the key first. */
    fun next() {
        check(count < limit) { "message limit reached: rotate the key" }
        count++
    }

    companion object {
        /** 2^31 messages: well below the 2^32 where random 96-bit nonces start to collide (NIST SP 800-38D). */
        const val DEFAULT_LIMIT: Long = 1L shl 31
    }
}
