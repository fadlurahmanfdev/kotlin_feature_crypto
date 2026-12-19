package com.fadlurahmanfdev.crypto_vault.model

/**
 * Options for an AES key in Android Keystore. The key is always AES-256-GCM.
 *
 * @property protection How the key is protected, for example StrongBox or user authentication.
 */
data class AESKeyOptions(
    val protection: KeyProtection = KeyProtection(),
)
