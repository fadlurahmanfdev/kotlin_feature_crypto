package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import javax.crypto.Cipher

/**
 * One Android Keystore encryption or decryption that was started and waits for the user to authenticate.
 *
 * What this class does (flow):
 * - Holds the initialised [cipher] and the input. Nothing is sent to Keystore until [finish].
 * - [finish] completes the operation in the format of the vault that started it. Start a new
 *   operation for each use.
 *
 * Your app decides (contract):
 * - How to ask the user. Put [cipher] into a `BiometricPrompt.CryptoObject`, and call [finish] after the prompt
 *   succeeds. Do not call methods of [cipher] yourself.
 *
 * @property cipher Only for `BiometricPrompt.CryptoObject`.
 */
class CryptoVaultCipherOperation internal constructor(
    val cipher: Cipher,
    private val action: String,
    private val complete: (Cipher) -> ByteArray,
) {
    /**
     * Completes the operation and returns its result. Throws `USER_NOT_AUTHENTICATED` when the key needs
     * authentication for every use and the prompt did not succeed.
     */
    fun finish(): ByteArray = vaultCall(action) { complete(cipher) }
}
