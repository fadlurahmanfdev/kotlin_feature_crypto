package com.fadlurahmanfdev.example.domain.contract

/**
 * The start of every payload of this app: `| version (1 byte) | key ID length (1 byte) | key ID |`.
 *
 * Crypto Vault returns the bare result of an operation. The version lets the app change its suite later, and the
 * key ID tells the reader which key to load. Both belong to the app's contract.
 */
object PayloadHeader {
    /** The only version this app writes and accepts. */
    const val VERSION: Byte = 1

    /** A payload split into its key ID and the rest. */
    class Parsed(
        val keyId: String,
        val body: ByteArray,
    )

    /** The header bytes for [keyId], which must be 1 to 255 bytes long. */
    fun write(keyId: String): ByteArray {
        val id = keyId.toByteArray()
        require(id.size in 1..MAX_KEY_ID_BYTES) { "key ID must be 1 to $MAX_KEY_ID_BYTES bytes" }
        return byteArrayOf(VERSION, id.size.toByte()) + id
    }

    /** Splits [payload], or returns null for a wrong version or a payload that is too short. */
    fun read(payload: ByteArray): Parsed? {
        if (payload.size < MIN_BYTES || payload[0] != VERSION) return null
        val idLength = payload[1].toInt() and MAX_KEY_ID_BYTES
        if (idLength == 0 || payload.size < 2 + idLength) return null
        return Parsed(
            keyId = String(payload, 2, idLength),
            body = payload.copyOfRange(2 + idLength, payload.size),
        )
    }

    private const val MAX_KEY_ID_BYTES = 255
    private const val MIN_BYTES = 3
}
