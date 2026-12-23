package com.fadlurahmanfdev.example.domain.contract

import java.math.BigInteger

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

    /** DER of a raw 64-byte signature. Throws [IllegalArgumentException] for any other length. */
    fun toDer(raw: ByteArray): ByteArray {
        require(raw.size == 2 * COMPONENT_BYTES) { "a raw P-256 signature is ${2 * COMPONENT_BYTES} bytes" }
        val body = integer(raw.copyOfRange(0, COMPONENT_BYTES)) + integer(raw.copyOfRange(COMPONENT_BYTES, raw.size))
        return byteArrayOf(SEQUENCE, body.size.toByte()) + body
    }

    /** The raw 64 bytes of a DER signature, or null when [der] is not exactly the DER that [toDer] writes. */
    fun toRaw(der: ByteArray): ByteArray? = runCatching {
        val rEnd = 4 + der[3]
        val raw = fixed(der.copyOfRange(4, rEnd)) + fixed(der.copyOfRange(rEnd + 2, der.size))
        // Strict: writing the numbers again must give the same bytes, so every other form is refused.
        raw.takeIf { toDer(it).contentEquals(der) }
    }.getOrNull()

    /** BigInteger writes the shortest positive form, with a 0x00 in front when the top bit is set. */
    private fun integer(unsigned: ByteArray): ByteArray {
        val value = BigInteger(1, unsigned).toByteArray()
        return byteArrayOf(INTEGER, value.size.toByte()) + value
    }

    private fun fixed(value: ByteArray): ByteArray {
        val digits = value.dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(COMPONENT_BYTES - digits.size) + digits
    }
}
