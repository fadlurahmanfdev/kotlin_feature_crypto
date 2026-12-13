package com.fadlurahmanfdev.crypto_vault.internal

import java.security.PrivateKey
import java.security.PublicKey
import javax.crypto.KeyAgreement

internal object Ecdh {
    const val EC_HKDF_INFO = "CryptoVaultEC-AES-256-GCM"
    const val X25519_HKDF_INFO = "CryptoVaultX25519-AES-256-GCM"

    /** Runs key agreement and HKDF-SHA256 together, then wipes the raw shared secret. */
    fun deriveKey(
        agreement: KeyAgreement,
        privateKey: PrivateKey,
        peerPublicKey: PublicKey,
        salt: ByteArray,
        info: ByteArray,
    ): ByteArray {
        agreement.init(privateKey)
        agreement.doPhase(peerPublicKey, true)
        val sharedSecret = agreement.generateSecret()
        return try {
            Hkdf.derive(sharedSecret, salt, info)
        } finally {
            sharedSecret.fill(0)
        }
    }
}
