package com.fadlurahmanfdev.example.domain.contract

import java.security.MessageDigest

/**
 * What this app puts into HPKE `info`. The `/cryptography` HPKE rules, as one example.
 *
 * ```text
 * context = | label | identifier | challenge |        (every field with a length in front)
 * info    = SHA-256(context)                          (32 bytes)
 * payload = | version | key ID length | key ID | enc | cipher text | tag |
 * ```
 *
 * HPKE has one channel for context, `info` (RFC 9180, section 8.1), and Crypto Vault passes it as it is.
 * RFC 9180, section 7.2.1, recommends 64 bytes or less so that every implementation accepts it. The readable
 * context is longer than that, so this app puts a hash of it into `info`. The recipient builds the same context
 * from its own state and hashes it the same way.
 *
 * The challenge is single-use and short-lived, so a payload cannot be replayed or moved to another request.
 */
object HpkeContract {
    /** The `info` of one request: 32 bytes, the SHA-256 of the length-prefixed context. */
    fun info(
        label: String,
        identifier: String,
        challenge: ByteArray,
    ): ByteArray = MessageDigest.getInstance("SHA-256").digest(
        LengthPrefixed.encode(label.toByteArray(), identifier.toByteArray(), challenge),
    )

    /** The payload to send: the header with the recipient key ID, then the HPKE output. */
    fun pack(
        keyId: String,
        hpkePayload: ByteArray,
    ): ByteArray = PayloadHeader.write(keyId) + hpkePayload
}
