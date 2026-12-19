package com.fadlurahmanfdev.crypto_vault.model

/** Where the private key of an Android Keystore key is kept. This is what the device says, not a proof. */
enum class KeyProtectionLevel {
    /** The key is handled in software. */
    SOFTWARE,

    /**
     * The key is in secure hardware, but the device cannot say which kind. Android below 12 (API 31) only
     * reports this.
     */
    SECURE_HARDWARE,

    /** The key is in the trusted execution environment (TEE). Android 12 (API 31) and above. */
    TRUSTED_ENVIRONMENT,

    /** The key is in StrongBox. Android 12 (API 31) and above. */
    STRONG_BOX,

    /** The device did not say. */
    UNKNOWN,
}
