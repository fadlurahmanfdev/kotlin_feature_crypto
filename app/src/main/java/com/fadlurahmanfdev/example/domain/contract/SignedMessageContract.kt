package com.fadlurahmanfdev.example.domain.contract

/**
 * What this app signs, and how it packs a signature. The `/cryptography` signed-message rules, as one example.
 *
 * ```text
 * | label | key ID | identifier | challenge or message ID | timestamp | content |
 * ```
 *
 * Every field has a length in front. The label is different for each flow. The recipient rebuilds the message from
 * its own state and never copies it from the sender. Ed25519, ECDSA and RSA-PSS all sign these same bytes.
 */
object SignedMessageContract {
    /** The bytes to sign. [timestamp] is in milliseconds. */
    fun message(
        label: String,
        keyId: String,
        identifier: String,
        challengeOrMessageId: ByteArray,
        timestamp: Long,
        content: ByteArray,
    ): ByteArray = LengthPrefixed.encode(
        label.toByteArray(),
        keyId.toByteArray(),
        identifier.toByteArray(),
        challengeOrMessageId,
        LengthPrefixed.number(timestamp),
        content,
    )

    /** The payload to send: the header with the key ID, then the signature. */
    fun pack(
        keyId: String,
        signature: ByteArray,
    ): ByteArray = PayloadHeader.write(keyId) + signature

    /** A payload split into key ID and signature. */
    class Unpacked(
        val keyId: String,
        val signature: ByteArray,
    )

    /** Splits [payload]. Returns null for a wrong version or a signature that is not [signatureBytes] long. */
    fun unpack(
        payload: ByteArray,
        signatureBytes: Int,
    ): Unpacked? {
        val parsed = PayloadHeader.read(payload) ?: return null
        if (parsed.body.size != signatureBytes) return null
        return Unpacked(parsed.keyId, parsed.body)
    }
}
