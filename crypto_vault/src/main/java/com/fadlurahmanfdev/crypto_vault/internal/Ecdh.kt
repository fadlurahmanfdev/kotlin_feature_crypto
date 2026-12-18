package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.security.PrivateKey
import java.security.PublicKey
import javax.crypto.KeyAgreement

internal object Ecdh {
    /** Runs key agreement and HKDF-SHA256 together. */
    fun deriveKey(
        agreement: KeyAgreement,
        privateKey: PrivateKey,
        peerPublicKey: PublicKey,
        salt: ByteArray,
        info: ByteArray,
    ): ByteArray =
        deriveKey(salt, info) {
            agreement.init(privateKey)
            agreement.doPhase(peerPublicKey, true)
            agreement.generateSecret()
        }

    /** Runs HKDF-SHA256 over the shared secret from [agree], then wipes the secret. */
    fun deriveKey(
        salt: ByteArray,
        info: ByteArray,
        agree: () -> ByteArray,
    ): ByteArray {
        if (info.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "infoBytes must not be empty")
        }
        val sharedSecret = agree()
        return try {
            // A low-order peer key forces an all-zero secret (RFC 7748, section 6.1).
            if (sharedSecret.all { it == 0.toByte() }) {
                throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "The peer public key is not safe to use")
            }
            Hkdf.derive(sharedSecret, salt, info)
        } finally {
            sharedSecret.fill(0)
        }
    }
}
