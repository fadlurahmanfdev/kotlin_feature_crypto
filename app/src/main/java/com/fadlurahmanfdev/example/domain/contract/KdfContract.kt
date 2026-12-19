package com.fadlurahmanfdev.example.domain.contract

/**
 * The HKDF salt and `info` of this app's ECDH sessions. The `/cryptography` ECDH rules, as one example.
 *
 * ```text
 * info = | label | sender public key | recipient public key | identifier | challenge | purpose |
 * ```
 *
 * - The salt is one fixed, non-secret value from the contract: the flow label.
 * - Public keys are in role order (sender first, never sorted) and in canonical form ([P256Point]).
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

    /** The HKDF `info` for one key. The public keys are the X.509 bytes that Crypto Vault gives. */
    fun info(
        label: String,
        senderPublicKey: ByteArray,
        recipientPublicKey: ByteArray,
        identifier: String,
        challenge: ByteArray,
        purpose: String,
    ): ByteArray = LengthPrefixed.encode(
        label.toByteArray(),
        P256Point.uncompressed(senderPublicKey),
        P256Point.uncompressed(recipientPublicKey),
        identifier.toByteArray(),
        challenge,
        purpose.toByteArray(),
    )
}
