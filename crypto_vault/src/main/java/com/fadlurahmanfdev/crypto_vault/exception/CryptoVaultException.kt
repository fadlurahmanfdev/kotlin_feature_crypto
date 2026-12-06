package com.fadlurahmanfdev.crypto_vault.exception

/**
 * Exception thrown by CryptoVault public APIs on failure.
 *
 * Check [code] to decide how to handle the error. Known values:
 * - `STRONG_BOX_NOT_SUPPORTED` — StrongBox was requested but the device does not support it
 * - `UNKNOWN` — unexpected Keystore or crypto failure
 * - `UNSUPPORTED_EC_TRANSFORMATION` — unsupported EC encryption transformation (legacy)
 * - `INVALID_KEY_SIZE` — key size is not allowed for that algorithm
 * - `INVALID_KEY_ALIAS` — Android Keystore alias is blank
 * - `KEY_PERMANENTLY_INVALIDATED` — Keystore key was invalidated; generate a new key
 * - `USER_NOT_AUTHENTICATED` — Keystore key needs user auth (PIN / biometric) first
 * - `INTEGRITY_CHECK_FAILED` — GCM check failed (data changed, or wrong key / IV)
 * - `KEY_TYPE_MISMATCH` — Keystore alias exists but is not the expected key type
 * - `KEY_NOT_FOUND` — Keystore alias does not exist or key material is missing
 * - `INVALID_BLOCK_MODE` — AES block mode is not supported for that call
 * - `ALGORITHM_NOT_SUPPORTED` — algorithm needs a newer Android version (Ed25519 / X25519 Keystore need API 33)
 *
 * @param code Short machine-readable error id (see list above).
 * @param message Human-readable error text.
 * @param cause Optional underlying failure from Android / JCA.
 */
data class CryptoVaultException(
    val code: String,
    override val message: String? = null,
    override val cause: Throwable? = null,
) : Throwable(message, cause)
