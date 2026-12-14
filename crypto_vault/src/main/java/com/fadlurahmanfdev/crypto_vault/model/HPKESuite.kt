package com.fadlurahmanfdev.crypto_vault.model

/**
 * The key encapsulation used by HPKE. Both suites use HKDF-SHA256 and AES-256-GCM.
 * Sender and recipient must use the same suite.
 */
enum class HPKESuite {
    /** DHKEM(X25519, HKDF-SHA256), RFC 9180. Works on every supported Android version. */
    X25519,

    /**
     * X-Wing: X25519 together with ML-KEM-768, which also protects against future quantum computers.
     * Needs Android 17, or Android 12 and above with SDK extension 22. X-Wing is still an IETF draft.
     */
    X_WING,
}
