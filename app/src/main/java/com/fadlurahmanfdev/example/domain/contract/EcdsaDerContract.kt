package com.fadlurahmanfdev.example.domain.contract

/**
 * The wire form of an ECDSA P-256 signature. A choice of the protocol, so it belongs to the app.
 *
 * Crypto Vault gives and takes the raw form: `r | s`, 64 bytes (what JWS `ES256` uses). Java `Signature`, OpenSSL,
 * X.509 and WebAuthn use ASN.1 DER: `SEQUENCE { INTEGER r, INTEGER s }`. Use this object when the other side reads
 * DER.
 *
 * ```text
 * DER = 0x30 | length | 0x02 | length r | r | 0x02 | length s | s     (8 to 72 bytes for P-256)
 * ```
 *
 * Reading is strict: only the one shortest DER form is accepted. A second form for the same signature is a
 * malleability risk, so everything else gives null (a length in long form, an extra leading zero, a negative
 * number, bytes after the sequence).
 */
object EcdsaDerContract {
    private const val COMPONENT_BYTES = 32
    private const val SEQUENCE: Byte = 0x30
    private const val INTEGER: Byte = 0x02
    private const val SIGN_BIT = 0x80
    private const val MAX_INTEGER_BYTES = COMPONENT_BYTES + 1

    /** DER of a raw 64-byte signature. Throws [IllegalArgumentException] for any other length. */
    fun toDer(raw: ByteArray): ByteArray {
        require(raw.size == 2 * COMPONENT_BYTES) { "a raw P-256 signature is ${2 * COMPONENT_BYTES} bytes" }
        val r = integer(raw.copyOfRange(0, COMPONENT_BYTES))
        val s = integer(raw.copyOfRange(COMPONENT_BYTES, raw.size))
        return byteArrayOf(SEQUENCE, (r.size + s.size).toByte()) + r + s
    }

    /** The raw 64 bytes of a DER signature, or null when [der] is not exactly the DER that [toDer] writes. */
    fun toRaw(der: ByteArray): ByteArray? {
        if (der.size < 2 || der[0] != SEQUENCE || der[1].toInt() and SIGN_BIT != 0 || der[1].toInt() != der.size - 2) {
            return null
        }
        val (r, afterR) = readInteger(der, 2) ?: return null
        val (s, afterS) = readInteger(der, afterR) ?: return null
        return if (afterS == der.size) r + s else null
    }

    /** One INTEGER: minimal, positive, with a 0x00 in front only when the top bit would make it negative. */
    private fun integer(unsigned: ByteArray): ByteArray {
        val start = unsigned.indexOfFirst { it != 0.toByte() }.let { if (it == -1) unsigned.size - 1 else it }
        val value = unsigned.copyOfRange(start, unsigned.size)
        val body = if (value[0].toInt() and SIGN_BIT != 0) byteArrayOf(0) + value else value
        return byteArrayOf(INTEGER, body.size.toByte()) + body
    }

    /** Reads the INTEGER at [offset]. Returns the 32-byte value and the offset after it, or null. */
    private fun readInteger(
        der: ByteArray,
        offset: Int,
    ): Pair<ByteArray, Int>? {
        if (offset + 2 > der.size || der[offset] != INTEGER) return null
        val length = der[offset + 1].toInt() and 0xFF
        val start = offset + 2
        val end = start + length
        if (length == 0 || length > MAX_INTEGER_BYTES || end > der.size) return null
        val first = der[start].toInt() and 0xFF
        if (first and SIGN_BIT != 0) return null // negative
        if (length > 1 && first == 0 && der[start + 1].toInt() and SIGN_BIT == 0) return null // not minimal
        val value = der.copyOfRange(if (first == 0 && length > 1) start + 1 else start, end)
        if (value.size > COMPONENT_BYTES) return null
        return ByteArray(COMPONENT_BYTES - value.size) + value to end
    }
}
