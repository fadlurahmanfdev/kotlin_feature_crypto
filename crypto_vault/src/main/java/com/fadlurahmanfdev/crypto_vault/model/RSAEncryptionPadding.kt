package com.fadlurahmanfdev.crypto_vault.model

enum class RSAEncryptionPadding {
    /** OAEP with SHA-256, MGF1 with SHA-1 (the combination Android Keystore supports). */
    OAEP_SHA256,

    /** RSAES-PKCS1-v1_5. Only for interoperating with systems that require it. */
    PKCS1,
}
