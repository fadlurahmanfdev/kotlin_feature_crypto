package com.fadlurahmanfdev.crypto_vault.internal.ed25519

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.Keys
import com.fadlurahmanfdev.crypto_vault.internal.shared.SignInput
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import java.math.BigInteger
import java.security.GeneralSecurityException

/**
 * Pure Ed25519 (RFC 8032, section 5.1) over exactly the bytes the caller passes. The signature is 64 bytes.
 * Software and Keystore keys share this code.
 *
 * Tink does the curve work. It already rejects a signature whose `S` is not smaller than the group order,
 * and a public key that is not a point. It does not reject small-order or non-canonical keys, so
 * [requirePublicKey] and [verify] do.
 */
internal object Ed25519Ops {
    const val KEY_BYTES = 32
    const val SIGNATURE_BYTES = 64

    private const val SIGN_BIT_INDEX = 255
    private const val PRIME_OFFSET = 19L
    private const val D_NUMERATOR = -121665L
    private const val D_DENOMINATOR = 121666L
    private const val HEX_RADIX = 16

    /** The field prime of Curve25519, 2^255 - 19. */
    private val PRIME = BigInteger.ONE.shiftLeft(SIGN_BIT_INDEX) - BigInteger.valueOf(PRIME_OFFSET)

    /** The curve constant `d = -121665 / 121666` of edwards25519. */
    private val CURVE_D =
        BigInteger.valueOf(D_NUMERATOR).multiply(BigInteger.valueOf(D_DENOMINATOR).modInverse(PRIME)).mod(PRIME)

    /**
     * The eight points of order 1, 2, 4 and 8, each in its canonical encoding. A signature or a key with one
     * of these points can be made to verify for many messages, so both are refused.
     */
    private val SMALL_ORDER_POINTS =
        listOf(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ).map { hex -> hex.chunked(2).map { it.toInt(HEX_RADIX).toByte() }.toByteArray() }

    fun generateKey(): CryptoVaultKeyPair {
        val pair = Ed25519Sign.KeyPair.newKeyPair()
        return CryptoVaultKeyPair(pair.privateKey, pair.publicKey)
    }

    fun derivePublicKey(seed: ByteArray): ByteArray {
        Keys.requireSize(seed, KEY_BYTES, "Ed25519 private key")
        return Ed25519Sign.KeyPair.newKeyPairFromSeed(seed).publicKey
    }

    /** Signs with a 32-byte seed. The public key is made from the seed inside Tink, never passed in. */
    fun sign(
        seed: ByteArray,
        data: ByteArray,
    ): ByteArray {
        Keys.requireSize(seed, KEY_BYTES, "Ed25519 private key")
        SignInput.requireSize(data)
        return Ed25519Sign(seed).sign(data)
    }

    /**
     * A bad public key throws `INVALID_KEY`. Everything about the signature itself, such as a wrong length,
     * a small-order `R`, `S` not smaller than the group order, another key or a changed byte, is `false`.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        SignInput.requireSize(data)
        requirePublicKey(publicKeyBytes)
        if (signatureBytes.size != SIGNATURE_BYTES) return false
        if (isSmallOrder(signatureBytes.copyOfRange(0, KEY_BYTES))) return false
        return try {
            Ed25519Verify(publicKeyBytes).verify(signatureBytes, data)
            true
        } catch (expectedInvalidSignature: GeneralSecurityException) {
            false
        }
    }

    /**
     * Accepts only a 32-byte canonical encoding of a point on the curve that is not of small order.
     * Everything else is `INVALID_KEY`.
     */
    fun requirePublicKey(publicKeyBytes: ByteArray) {
        Keys.requireSize(publicKeyBytes, KEY_BYTES, "Ed25519 public key")
        when {
            !isCanonicalPoint(publicKeyBytes) ->
                invalidKey("The Ed25519 public key is not a point on the curve")
            isSmallOrder(publicKeyBytes) -> invalidKey("The Ed25519 public key is a small-order point")
        }
    }

    private fun invalidKey(reason: String): Nothing =
        throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, reason)

    private fun isSmallOrder(encodedPoint: ByteArray): Boolean =
        SMALL_ORDER_POINTS.any { it.contentEquals(encodedPoint) }

    /**
     * RFC 8032, section 5.1.3: `y` must be smaller than the prime, and `x^2 = (y^2 - 1) / (d*y^2 + 1)` must
     * have a root. The sign bit must be `0` when `x` is `0`.
     */
    private fun isCanonicalPoint(encodedPoint: ByteArray): Boolean {
        val value = BigInteger(1, encodedPoint.reversedArray())
        val signBit = value.testBit(SIGN_BIT_INDEX)
        val y = value.clearBit(SIGN_BIT_INDEX)
        val xSquared = if (y < PRIME) xSquared(y) else null
        return when {
            xSquared == null -> false
            xSquared.signum() == 0 -> !signBit
            else -> hasSquareRoot(xSquared)
        }
    }

    /** `(y^2 - 1) / (d*y^2 + 1)`, or `null` when the denominator is `0`. */
    private fun xSquared(y: BigInteger): BigInteger? {
        val ySquared = y.multiply(y).mod(PRIME)
        val numerator = ySquared.subtract(BigInteger.ONE).mod(PRIME)
        val denominator = CURVE_D.multiply(ySquared).add(BigInteger.ONE).mod(PRIME)
        return if (denominator.signum() == 0) null else numerator.multiply(denominator.modInverse(PRIME)).mod(PRIME)
    }

    /** Euler's criterion: a non-zero number has a square root when it to the power `(p - 1) / 2` is 1. */
    private fun hasSquareRoot(value: BigInteger): Boolean =
        value.modPow(PRIME.subtract(BigInteger.ONE).shiftRight(1), PRIME) == BigInteger.ONE
}
