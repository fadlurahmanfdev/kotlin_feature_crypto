package com.fadlurahmanfdev.crypto_vault.model

/**
 * What the device says about an Ed25519 key in Android Keystore.
 *
 * @property protectionLevel Where the private key is kept. Many devices keep Ed25519 keys in software, so
 *   check this before you trust the key. Send it with the public key when you register the key, so the other
 *   side can apply its policy. It is a claim: when the other side needs proof, use
 *   [Ed25519KeyOptions.attestationChallenge].
 */
data class Ed25519KeyInfo(
    val protectionLevel: KeyProtectionLevel,
)
