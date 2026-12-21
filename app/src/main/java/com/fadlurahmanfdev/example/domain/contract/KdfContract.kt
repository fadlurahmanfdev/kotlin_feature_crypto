package com.fadlurahmanfdev.example.domain.contract

/**
 * The HKDF salt and `info` of this app's key-agreement sessions, on P-256 and X25519. The `/cryptography` ECDH
 * rules, as one example.
 *
 * ```text
 * info = | label | sender public key | recipient public key | identifier | challenge | purpose |
 * ```
 *
 * - The salt is one fixed, non-secret value from the contract: the flow label.
 * - Public keys are in role order (sender first, never sorted) and in canonical form (for P-256, [P256Point]; for X25519, the raw 32 bytes).
 * - Every key has its own `purpose`, so each direction gets its own key from its own HKDF call.
 * - Every field has a length in front.
 */
object KdfContract {
    /** Purpose of the key that protects messages from the sender to the recipient. */
    const val SENDER_TO_RECIPIENT = "encrypt sender-to-recipient"

    /** Purpose of the key that protects messages from the recipient to the sender. */
    const val RECIPIENT_TO_SENDER = "encrypt recipient-to-sender"

    /** The HKDF salt for [label]. */
    fun salt(label: String): ByteArray = label.toByteArray()

    /**
     * The HKDF `info` for one key. [canonical] turns a public key, as Crypto Vault gives it, into the one form
     * both sides put into `info`. The default is the P-256 point.
     */
    fun info(
        label: String,
        senderPublicKey: ByteArray,
        recipientPublicKey: ByteArray,
        identifier: String,
        challenge: ByteArray,
        purpose: String,
        canonical: (ByteArray) -> ByteArray = P256Point::uncompressed,
    ): ByteArray = LengthPrefixed.encode(
        label.toByteArray(),
        canonical(senderPublicKey),
        canonical(recipientPublicKey),
        identifier.toByteArray(),
        challenge,
        purpose.toByteArray(),
    )
}
