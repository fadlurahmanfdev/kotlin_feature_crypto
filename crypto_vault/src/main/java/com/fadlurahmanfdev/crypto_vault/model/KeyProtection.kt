package com.fadlurahmanfdev.crypto_vault.model

/**
 * How an Android Keystore key is protected.
 *
 * @property strongBoxBacked Store the key in StrongBox (API 28+). Not available for Ed25519 or X25519.
 * @property userAuthenticationValiditySeconds `null` means no user authentication. A positive value
 *   lets the key be used for that many seconds after the user unlocks with biometrics or the device
 *   credential. Authentication on every single use is not supported.
 */
data class KeyProtection(
    val strongBoxBacked: Boolean = false,
    val userAuthenticationValiditySeconds: Int? = null,
)
