package com.fadlurahmanfdev.crypto_vault.model

/**
 * Result of an AES encryption that returns both ciphertext and IV together.
 *
 * Keep both fields. Decrypt needs the same [encryptedBytes] and [ivBytes] with the same key.
 *
 * @property encryptedBytes Ciphertext. For GCM this also includes the authentication tag.
 * @property ivBytes Initialization vector from the cipher. Required for decrypt. Not a secret,
 *           but must stay paired with [encryptedBytes].
 */
data class EncryptedData(
    val encryptedBytes: ByteArray,
    val ivBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as EncryptedData

        if (!encryptedBytes.contentEquals(other.encryptedBytes)) return false
        if (!ivBytes.contentEquals(other.ivBytes)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = encryptedBytes.contentHashCode()
        result = 31 * result + ivBytes.contentHashCode()
        return result
    }
}
