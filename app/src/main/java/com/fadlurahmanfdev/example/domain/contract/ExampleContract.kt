package com.fadlurahmanfdev.example.domain.contract

import java.nio.ByteBuffer

/**
 * The contract of this sample app: which bytes it signs, which `info` it derives a key with, and which `aad`
 * it binds to a message.
 *
 * It lives in the app, not in Crypto Vault. The library signs, encrypts and derives exactly the bytes it gets.
 * Your own app defines what those bytes hold, and your server builds the same bytes. Every field has a 4-byte
 * big-endian length in front, so two different sets of fields can never give the same bytes.
 */
object ExampleContract {
    /** The bytes to sign: a label for the flow, the key ID, the identifier of the record, and the content. */
    fun signedMessage(
        label: String,
        keyId: String,
        identifier: String,
        content: ByteArray,
    ): ByteArray = lengthPrefixed(label.toByteArray(), keyId.toByteArray(), identifier.toByteArray(), content)

    /** The HKDF `info`: a label, both public keys in role order (initiator first), and the purpose of the key. */
    fun kdfInfo(
        label: String,
        initiatorPublicKey: ByteArray,
        responderPublicKey: ByteArray,
        purpose: String,
    ): ByteArray = lengthPrefixed(label.toByteArray(), initiatorPublicKey, responderPublicKey, purpose.toByteArray())

    /** The `aad` of an AES payload: a label for the flow and the record it belongs to. */
    fun aad(
        label: String,
        recordId: String,
    ): ByteArray = lengthPrefixed(label.toByteArray(), recordId.toByteArray())

    private fun lengthPrefixed(vararg fields: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(fields.sumOf { Int.SIZE_BYTES + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }
}
