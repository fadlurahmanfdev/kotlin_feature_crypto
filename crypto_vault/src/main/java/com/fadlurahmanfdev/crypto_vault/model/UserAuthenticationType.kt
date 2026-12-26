package com.fadlurahmanfdev.crypto_vault.model

/**
 * Which authentication unlocks an Android Keystore key. These are the types of
 * `KeyGenParameterSpec.Builder.setUserAuthenticationParameters`.
 */
enum class UserAuthenticationType {
    /** A strong (Class 3) biometric only: `KeyProperties.AUTH_BIOMETRIC_STRONG`. */
    BIOMETRIC_STRONG,

    /** The screen lock PIN, pattern or password only: `KeyProperties.AUTH_DEVICE_CREDENTIAL`. */
    DEVICE_CREDENTIAL,

    /** Either of the two. */
    BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL,
}
