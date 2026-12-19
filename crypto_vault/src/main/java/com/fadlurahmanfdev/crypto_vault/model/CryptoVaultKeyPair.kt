package com.fadlurahmanfdev.crypto_vault.model

/**
 * A software key pair as bytes. The caller is responsible for protecting [privateKeyBytes].
 *
 * | Algorithm | Private key | Public key |
 * |---|---|---|
 * | RSA, EC P-256 | PKCS#8 DER | X.509 SubjectPublicKeyInfo DER |
 * | Ed25519 | 32-byte seed (RFC 8032) | 32 raw bytes |
 * | X25519, HPKE X25519 | 32 raw bytes (RFC 7748) | 32 raw bytes |
 * | HPKE X-Wing | 32-byte seed | 1216 raw bytes |
 *
 * Wipe [privateKeyBytes] with `fill(0)` when you are done with it.
 */
data class CryptoVaultKeyPair(
    val privateKeyBytes: ByteArray,
    val publicKeyBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CryptoVaultKeyPair) return false
        return privateKeyBytes.contentEquals(other.privateKeyBytes) &&
            publicKeyBytes.contentEquals(other.publicKeyBytes)
    }

    override fun hashCode(): Int = 31 * privateKeyBytes.contentHashCode() + publicKeyBytes.contentHashCode()
}
