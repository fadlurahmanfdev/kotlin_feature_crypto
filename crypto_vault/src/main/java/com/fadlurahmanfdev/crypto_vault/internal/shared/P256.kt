package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.google.crypto.tink.subtle.EllipticCurves
import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECParameterSpec
import java.security.spec.ECPublicKeySpec

/** A P-256 public key that passed every check. */
internal class P256PublicKey(
    val key: PublicKey,
    /** SEC 1 uncompressed point: `0x04 | x | y`, 65 bytes. */
    val point: ByteArray,
    /** X.509 SubjectPublicKeyInfo DER, 91 bytes. */
    val encoded: ByteArray,
)

/** Strict encoding and validation of NIST P-256 keys. Nothing here trusts the Android provider to validate. */
internal object P256 {
    const val COORDINATE_BYTES = 32
    const val POINT_BYTES = 1 + 2 * COORDINATE_BYTES

    private const val UNCOMPRESSED_TAG: Byte = 0x04

    /** SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 } BIT STRING } header, RFC 5480. */
    @Suppress("MagicNumber")
    private val SPKI_HEADER =
        intArrayOf(
            0x30,
            0x59,
            0x30,
            0x13,
            0x06,
            0x07,
            0x2a,
            0x86,
            0x48,
            0xce,
            0x3d,
            0x02,
            0x01,
            0x06,
            0x08,
            0x2a,
            0x86,
            0x48,
            0xce,
            0x3d,
            0x03,
            0x01,
            0x07,
            0x03,
            0x42,
            0x00,
        ).map { it.toByte() }.toByteArray()

    private const val SPKI_BYTES = 91

    val params: ECParameterSpec = EllipticCurves.getNistP256Params()

    /**
     * Decodes an X.509 DER P-256 public key. Any other curve, a compressed or hybrid point, trailing bytes,
     * a coordinate that is not smaller than the field size, or a point that is not on the curve gives
     * `INVALID_KEY`.
     */
    fun decodePublicKey(encoded: ByteArray): P256PublicKey {
        try {
            require(encoded.size == SPKI_BYTES && encoded.copyOf(SPKI_HEADER.size).contentEquals(SPKI_HEADER)) {
                "not a P-256 SubjectPublicKeyInfo"
            }
            val point = encoded.copyOfRange(SPKI_HEADER.size, encoded.size)
            val ecPoint =
                EllipticCurves.pointDecode(
                    EllipticCurves.CurveType.NIST_P256,
                    EllipticCurves.PointFormatType.UNCOMPRESSED,
                    point,
                )
            val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ecPoint, params))
            return P256PublicKey(key, point, encoded.copyOf())
        } catch (e: Exception) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid EC P-256 public key", e)
        }
    }

    /** Decodes a PKCS#8 private key and checks that it is a P-256 key. */
    fun decodePrivateKey(encoded: ByteArray): ECPrivateKey {
        val key = Keys.privateKey("EC", encoded)
        if (key !is ECPrivateKey || key.params.curve != params.curve || key.params.order != params.order) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid EC P-256 private key")
        }
        return key
    }

    /** The canonical form of a public key made by a provider: the same bytes that [decodePublicKey] accepts. */
    fun canonical(publicKey: ECPublicKey): P256PublicKey {
        val point = ByteArray(POINT_BYTES)
        point[0] = UNCOMPRESSED_TAG
        fixedWidth(publicKey.w.affineX.toByteArray()).copyInto(point, 1)
        fixedWidth(publicKey.w.affineY.toByteArray()).copyInto(point, 1 + COORDINATE_BYTES)
        return decodePublicKey(SPKI_HEADER + point)
    }

    /** Left-pads or trims the sign byte of a `BigInteger.toByteArray()` value to [COORDINATE_BYTES]. */
    fun fixedWidth(value: ByteArray): ByteArray {
        if (value.size > COORDINATE_BYTES && value.take(value.size - COORDINATE_BYTES).any { it != 0.toByte() }) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Value is longer than 32 bytes")
        }
        val out = ByteArray(COORDINATE_BYTES)
        val length = minOf(value.size, COORDINATE_BYTES)
        value.copyInto(out, COORDINATE_BYTES - length, value.size - length, value.size)
        return out
    }
}
