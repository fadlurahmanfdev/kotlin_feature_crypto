package com.fadlurahmanfdev.crypto_vault.model

/**
 * Options for an Ed25519 key in Android Keystore.
 *
 * @property protection How the key is protected, for example user authentication. StrongBox does not support
 *   Ed25519, so `strongBoxBacked = true` throws `STRONG_BOX_NOT_SUPPORTED`.
 * @property attestationChallenge `null` means no attestation. When it is set, Keystore adds an attestation
 *   certificate chain to the key. Read it with `CryptoVaultCertificateManager.getCertificateChain` and send
 *   it to the party that needs proof that the key is in hardware. The challenge must come from that party,
 *   must not be empty, and is at most 128 bytes.
 */
data class Ed25519KeyOptions(
    val protection: KeyProtection = KeyProtection(),
    val attestationChallenge: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Ed25519KeyOptions) return false
        return protection == other.protection &&
            attestationChallenge.contentEquals(other.attestationChallenge)
    }

    override fun hashCode(): Int = 31 * protection.hashCode() + attestationChallenge.contentHashCode()
}
