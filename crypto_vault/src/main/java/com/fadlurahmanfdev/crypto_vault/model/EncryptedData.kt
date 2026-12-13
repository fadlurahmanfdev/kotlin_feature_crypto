package com.fadlurahmanfdev.crypto_vault.model

/**
 * Result of an AES encryption. Both fields are needed to decrypt. The IV is not secret.
 *
 * In GCM mode [encryptedBytes] ends with the 16-byte authentication tag.
 */
data class EncryptedData(
    val encryptedBytes: ByteArray,
    val ivBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedData) return false
        return encryptedBytes.contentEquals(other.encryptedBytes) && ivBytes.contentEquals(other.ivBytes)
    }

    override fun hashCode(): Int = 31 * encryptedBytes.contentHashCode() + ivBytes.contentHashCode()
}
