package com.fadlurahmanfdev.crypto_vault.exception

/** Stable failure reasons. The names are safe to forward to other layers, such as a Flutter plugin. */
enum class CryptoVaultErrorCode {
    /** StrongBox was requested but is not available for this device or algorithm. */
    STRONG_BOX_NOT_SUPPORTED,

    /** The key size is not supported. */
    INVALID_KEY_SIZE,

    /** The Keystore alias is blank. */
    INVALID_KEY_ALIAS,

    /** Key bytes could not be parsed as the expected key. */
    INVALID_KEY,

    /** Another argument is out of range, or the input is malformed. */
    INVALID_ARGUMENT,

    /** The Keystore key was invalidated and must be generated again. */
    KEY_PERMANENTLY_INVALIDATED,

    /** The Keystore key needs the user to authenticate first. */
    USER_NOT_AUTHENTICATED,

    /** Authenticated decryption failed: the data was changed, or the key is wrong. */
    INTEGRITY_CHECK_FAILED,

    /** The alias holds a key of another type. */
    KEY_TYPE_MISMATCH,

    /** Nothing is stored under the alias. */
    KEY_NOT_FOUND,

    /** The algorithm needs a newer Android version. */
    ALGORITHM_NOT_SUPPORTED,

    /** Any other failure. See the cause. */
    UNKNOWN,
}
