package com.fadlurahmanfdev.example.domain.contract

/**
 * The canonical form of a P-256 public key for HKDF `info`: the 65-byte uncompressed point (`04 | x | y`).
 *
 * Crypto Vault gives and takes the X.509 form (91 bytes). Two sides that put different encodings of the same key
 * into `info` derive different keys, so the contract fixes one form.
 */
object P256Point {
    private val SPKI_HEADER = byteArrayOf(
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    )
    private const val POINT_BYTES = 65

    /** The uncompressed point of an X.509 P-256 public key. Throws [IllegalArgumentException] for any other key. */
    fun uncompressed(x509PublicKey: ByteArray): ByteArray {
        require(
            x509PublicKey.size == SPKI_HEADER.size + POINT_BYTES &&
                x509PublicKey.copyOfRange(0, SPKI_HEADER.size).contentEquals(SPKI_HEADER) &&
                x509PublicKey[SPKI_HEADER.size] == 0x04.toByte(),
        ) { "not an uncompressed P-256 X.509 public key" }
        return x509PublicKey.copyOfRange(SPKI_HEADER.size, x509PublicKey.size)
    }
}
