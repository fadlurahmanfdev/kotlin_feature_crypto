package com.fadlurahmanfdev.crypto_vault.internal.aes

/**
 * Raw output of one AES-GCM encryption. The IV is not secret.
 *
 * [encryptedBytes] is the cipher text followed by the 16-byte authentication tag.
 */
internal class EncryptedData(
    val encryptedBytes: ByteArray,
    val ivBytes: ByteArray,
)
