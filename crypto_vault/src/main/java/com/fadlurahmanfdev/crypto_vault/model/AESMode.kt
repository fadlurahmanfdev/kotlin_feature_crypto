package com.fadlurahmanfdev.crypto_vault.model

enum class AESMode {
    /** AES/GCM/NoPadding. Authenticated; use this unless you must interoperate with CBC data. */
    GCM,

    /** AES/CBC/PKCS7Padding. Not authenticated: changes to the ciphertext are not detected reliably. */
    CBC,
}
