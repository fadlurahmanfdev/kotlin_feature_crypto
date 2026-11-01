package com.fadlurahmanfdev.crypto_vault.model

/**
 * Asymmetric key pair as raw key bytes (used by ED25519).
 *
 * @property privateKeyBytes Private key bytes for that algorithm (ED25519 raw private key).
 * @property publicKeyBytes Public key bytes for that algorithm (ED25519 raw public key).
 */
data class CryptoVaultKeyPair(
    val privateKeyBytes: ByteArray,
    val publicKeyBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as CryptoVaultKeyPair

        if (!privateKeyBytes.contentEquals(other.privateKeyBytes)) return false
        if (!publicKeyBytes.contentEquals(other.publicKeyBytes)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = privateKeyBytes.contentHashCode()
        result = 31 * result + publicKeyBytes.contentHashCode()
        return result
    }
}
