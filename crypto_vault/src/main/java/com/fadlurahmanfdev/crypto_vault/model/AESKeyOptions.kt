package com.fadlurahmanfdev.crypto_vault.model

/** Options for an AES key in Android Keystore. The key only works with [mode]. */
data class AESKeyOptions(
    val keySize: Int = 256,
    val mode: AESMode = AESMode.GCM,
    val protection: KeyProtection = KeyProtection(),
)
