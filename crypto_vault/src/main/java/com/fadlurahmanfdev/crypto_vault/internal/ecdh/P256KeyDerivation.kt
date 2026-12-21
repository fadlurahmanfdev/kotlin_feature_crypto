package com.fadlurahmanfdev.crypto_vault.internal.ecdh

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.ecdsa.EcdsaOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.google.crypto.tink.subtle.EllipticCurves
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPublicKeySpec

/**
 * Finds the public key of a P-256 private key. The JCA has no call for it, and a PKCS#8 key does not always
 * carry the public key. The x-coordinate comes from [EcdhOps.publicKeyX]. Two points share it, so a test
 * signature picks the right one. Only public values go through the big-number code.
 */
internal object P256KeyDerivation {
    private val TEST_MESSAGE = ByteArray(1)

    /** SEC 1 compressed point tags: the y-coordinate is even (`0x02`) or odd (`0x03`). */
    private const val EVEN_Y: Byte = 0x02
    private const val ODD_Y: Byte = 0x03
    private val COMPRESSED_TAGS = listOf(EVEN_Y, ODD_Y)

    /** The X.509 public key of [privateKeyBytes] (PKCS#8), as `generateKey` returns it. */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray {
        val privateKey = P256.decodePrivateKey(privateKeyBytes)
        val x = EcdhOps.publicKeyX(privateKey)
        val signature = EcdsaOps.sign(privateKey, TEST_MESSAGE)
        return COMPRESSED_TAGS.firstNotNullOfOrNull { tag ->
            val candidate = candidate(tag, x)
            candidate.takeIf { EcdsaOps.verify(it, TEST_MESSAGE, signature) }
        } ?: throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid EC P-256 private key")
    }

    private fun candidate(
        tag: Byte,
        x: ByteArray,
    ): ByteArray {
        val point =
            EllipticCurves.pointDecode(
                EllipticCurves.CurveType.NIST_P256,
                EllipticCurves.PointFormatType.COMPRESSED,
                byteArrayOf(tag) + x,
            )
        val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, P256.params))
        return P256.canonical(key as ECPublicKey).encoded
    }
}
