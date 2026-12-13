package com.fadlurahmanfdev.crypto_vault.model

/** Options for an RSA key in Android Keystore. The key only works with the chosen paddings. */
data class RSAKeyOptions(
    val keySize: Int = 2048,
    val encryptionPadding: RSAEncryptionPadding = RSAEncryptionPadding.OAEP_SHA256,
    val signaturePadding: RSASignaturePadding = RSASignaturePadding.PSS,
    val protection: KeyProtection = KeyProtection(),
)
