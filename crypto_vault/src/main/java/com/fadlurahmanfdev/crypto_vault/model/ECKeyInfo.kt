package com.fadlurahmanfdev.crypto_vault.model

/**
 * What the device says about an EC key in Android Keystore.
 *
 * @property protectionLevel Where the private key is kept. Send it with the public key when you register the
 *   key, so the other side can apply its policy. It is a claim: when the other side needs proof, use
 *   [ECKeyOptions.attestationChallenge].
 */
data class ECKeyInfo(
    val protectionLevel: KeyProtectionLevel,
)
