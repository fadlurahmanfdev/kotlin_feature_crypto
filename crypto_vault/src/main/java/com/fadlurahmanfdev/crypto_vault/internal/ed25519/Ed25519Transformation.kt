package com.fadlurahmanfdev.crypto_vault.internal.ed25519

import android.security.keystore.KeyProperties

/**
 * Android Keystore Ed25519 constants.
 *
 * Keys are generated as EC with curve name `ed25519`. Ed25519 hashes internally, so the
 * Keystore digest is [KeyProperties.DIGEST_NONE].
 */
internal object Ed25519Transformation {
    const val CURVE_NAME = "ed25519"
    const val SIGNATURE_ALGORITHM = "Ed25519"
    const val KEY_ALGORITHM = KeyProperties.KEY_ALGORITHM_EC

    /** KeyMint rejects Ed25519 sign input longer than 16 KiB. */
    const val MAX_SIGN_INPUT_BYTES = 16 * 1024
}
