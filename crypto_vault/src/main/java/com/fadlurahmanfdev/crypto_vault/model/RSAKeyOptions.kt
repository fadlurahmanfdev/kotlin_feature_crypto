package com.fadlurahmanfdev.crypto_vault.model

/**
 * Options for an RSA key in Android Keystore.
 *
 * @property keySize The size to try first, in bits: 2048, 3072 or 4096. The default is 3072.
 * @property fallbackKeySize The size to use when the device cannot make a [keySize] key, for example
 *   StrongBox, which only makes 2048-bit RSA keys. It must be 2048 or 3072 and smaller than [keySize].
 *   `null` means no fallback: the call fails instead. The library never goes below 2048 bits. Read the size
 *   that you got with `getKeyInfo`.
 * @property protection How the key is protected, for example StrongBox or user authentication.
 * @property attestationChallenge `null` means no attestation. When it is set, Keystore adds an attestation
 *   certificate chain to the key. Read it with `CryptoVaultCertificateManager.getCertificateChain` and send
 *   it to the party that needs proof that the key is in hardware. The challenge must come from that party,
 *   must not be empty, and is at most 128 bytes.
 */
data class RSAKeyOptions(
    val keySize: Int = 3072,
    val fallbackKeySize: Int? = 2048,
    val protection: KeyProtection = KeyProtection(),
    val attestationChallenge: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RSAKeyOptions) return false
        return keySize == other.keySize &&
            fallbackKeySize == other.fallbackKeySize &&
            protection == other.protection &&
            attestationChallenge.contentEquals(other.attestationChallenge)
    }

    override fun hashCode(): Int {
        var result = keySize
        result = 31 * result + (fallbackKeySize ?: 0)
        result = 31 * result + protection.hashCode()
        result = 31 * result + attestationChallenge.contentHashCode()
        return result
    }
}
