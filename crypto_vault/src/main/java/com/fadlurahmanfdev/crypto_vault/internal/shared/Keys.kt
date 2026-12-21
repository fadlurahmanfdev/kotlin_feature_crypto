package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec

internal object Keys {
    fun publicKey(
        algorithm: String,
        bytes: ByteArray,
    ): PublicKey =
        parse(algorithm, "public") {
            KeyFactory.getInstance(algorithm).generatePublic(X509EncodedKeySpec(bytes))
        }

    fun privateKey(
        algorithm: String,
        bytes: ByteArray,
    ): PrivateKey =
        parse(algorithm, "private") {
            KeyFactory.getInstance(algorithm).generatePrivate(PKCS8EncodedKeySpec(bytes))
        }

    private fun <T> parse(
        algorithm: String,
        kind: String,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: Exception) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid $algorithm $kind key", e)
        }

    fun requireSize(
        bytes: ByteArray,
        size: Int,
        name: String,
    ) {
        if (bytes.size != size) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY,
                "$name must be $size bytes, but was ${bytes.size}",
            )
        }
    }
}
