package com.fadlurahmanfdev.crypto_vault.model

/**
 * The key encapsulation used by HPKE. Both suites use base mode, HKDF-SHA256 and AES-256-GCM.
 * Sender and recipient must use the same suite. The library never switches from one suite to another by
 * itself.
 */
enum class HPKESuite {
    /**
     * DHKEM(X25519, HKDF-SHA256), RFC 9180 (KEM `0x0020`). Works on every supported Android version.
     * Public key 32 bytes, `enc` 32 bytes.
     */
    X25519,

    /**
     * X-Wing: X25519 together with ML-KEM-768, which also protects against future quantum computers.
     * Public key 1216 bytes, `enc` 1120 bytes.
     * Needs Android 17, or Android 12 and above with SDK extension 22. X-Wing is still an IETF draft.
     */
    X_WING,
}
