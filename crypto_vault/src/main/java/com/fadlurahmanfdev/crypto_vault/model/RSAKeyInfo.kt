package com.fadlurahmanfdev.crypto_vault.model

/**
 * What the device says about an RSA key in Android Keystore.
 *
 * @property keySize The real size of the key in bits. It is smaller than the size that you asked for when the
 *   fallback size was used.
 * @property protectionLevel Where the private key is kept. It is a claim: when the other side needs proof, use
 *   [RSAKeyOptions.attestationChallenge].
 *
 * Send both values with the public key when you register the key, so the other side can apply its policy.
 */
data class RSAKeyInfo(
    val keySize: Int,
    val protectionLevel: KeyProtectionLevel,
)
