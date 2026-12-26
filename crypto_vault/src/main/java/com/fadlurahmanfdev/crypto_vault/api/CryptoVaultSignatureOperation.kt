package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import java.security.Signature

/**
 * One Android Keystore signature that was started and waits for the user to authenticate.
 *
 * What this class does (flow):
 * - Holds the initialised [signature] and the input. Nothing is sent to Keystore until [finish].
 * - [finish] completes the operation in the format of the vault that started it. Start a new
 *   operation for each use.
 *
 * Your app decides (contract):
 * - How to ask the user. Put [signature] into a `BiometricPrompt.CryptoObject`, and call [finish] after the prompt
 *   succeeds. Do not call methods of [signature] yourself.
 *
 * @property signature Only for `BiometricPrompt.CryptoObject`.
 */
class CryptoVaultSignatureOperation internal constructor(
    val signature: Signature,
    private val action: String,
    private val complete: (Signature) -> ByteArray,
) {
    /**
     * Completes the operation and returns its result. Throws `USER_NOT_AUTHENTICATED` when the key needs
     * authentication for every use and the prompt did not succeed.
     */
    fun finish(): ByteArray = vaultCall(action) { complete(signature) }
}
