package com.fadlurahmanfdev.example.domain.contract

/**
 * What this app puts into HPKE `info`. The `/cryptography` HPKE rules, as one example.
 *
 * ```text
 * info    = | label | identifier | challenge |
 * payload = | version | key ID length | key ID | enc | cipher text | tag |
 * ```
 *
 * The challenge is single-use and short-lived, so a payload cannot be replayed or moved to another request.
 */
object HpkeContract {
    /** The `info` of one request. */
    fun info(
        label: String,
        identifier: String,
        challenge: ByteArray,
    ): ByteArray = LengthPrefixed.encode(label.toByteArray(), identifier.toByteArray(), challenge)

    /** The payload to send: the header with the recipient key ID, then the HPKE output. */
    fun pack(
        keyId: String,
        hpkePayload: ByteArray,
    ): ByteArray = PayloadHeader.write(keyId) + hpkePayload
}
