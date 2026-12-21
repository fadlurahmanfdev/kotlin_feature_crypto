package com.fadlurahmanfdev.crypto_vault.internal.ecdsa

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.google.crypto.tink.subtle.EllipticCurves
import java.math.BigInteger
import java.security.GeneralSecurityException

/**
 * The one place where ECDSA signatures change between the DER that the JCA uses and the raw `r | s` that
 * Crypto Vault uses: 64 bytes, `r` then `s`, each big-endian and padded to 32 bytes.
 */
internal object EcdsaSignatureFormat {
    const val RAW_BYTES = 2 * P256.COORDINATE_BYTES

    private val ORDER: BigInteger = P256.params.order

    /** Converts a DER signature made by the JCA. Strict DER only. */
    fun toRaw(der: ByteArray): ByteArray {
        val raw =
            try {
                EllipticCurves.ecdsaDer2Ieee(der, RAW_BYTES)
            } catch (e: GeneralSecurityException) {
                throw CryptoVaultException(CryptoVaultErrorCode.UNKNOWN, "The signer made a malformed signature", e)
            }
        if (!isInRange(raw)) {
            throw CryptoVaultException(CryptoVaultErrorCode.UNKNOWN, "The signer made a signature out of range")
        }
        return raw
    }

    /**
     * Converts a raw signature to DER for the JCA. Returns `null` when [raw] is not exactly 64 bytes, or when
     * `r` or `s` is `0` or not smaller than the group order.
     */
    fun toDer(raw: ByteArray): ByteArray? =
        if (isInRange(raw)) {
            try {
                EllipticCurves.ecdsaIeee2Der(raw)
            } catch (expectedInvalidSignature: GeneralSecurityException) {
                null
            }
        } else {
            null
        }

    private fun isInRange(raw: ByteArray): Boolean {
        if (raw.size != RAW_BYTES) return false
        val r = BigInteger(1, raw.copyOfRange(0, P256.COORDINATE_BYTES))
        val s = BigInteger(1, raw.copyOfRange(P256.COORDINATE_BYTES, RAW_BYTES))
        return r.signum() > 0 && r < ORDER && s.signum() > 0 && s < ORDER
    }
}
