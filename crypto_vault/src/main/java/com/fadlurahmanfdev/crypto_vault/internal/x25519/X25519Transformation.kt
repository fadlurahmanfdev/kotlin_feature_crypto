package com.fadlurahmanfdev.crypto_vault.internal.x25519

/**
 * Android Keystore X25519 constants.
 *
 * Keys are generated as EC with curve name `x25519` and purpose `AGREE_KEY` only.
 */
internal object X25519Transformation {
    const val CURVE_NAME = "x25519"
    const val KEY_AGREEMENT_ALGORITHM = "XDH"
    const val DEFAULT_HKDF_INFO = "CryptoVaultX25519-AES-256-GCM"

    fun defaultHkdfInfoBytes(): ByteArray = DEFAULT_HKDF_INFO.toByteArray(Charsets.UTF_8)
}
