package com.fadlurahmanfdev.crypto_vault.api.ed25519

import android.os.Build
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.signBytes
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import java.security.KeyPair
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Ed25519 with private keys that never leave Android Keystore (API 33, no StrongBox).
 * Public keys are 32 raw bytes, the same format as [CryptoVaultED25519].
 */
class CryptoVaultED25519AndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        /** KeyMint rejects longer Ed25519 input. */
        private const val MAX_SIGN_INPUT_BYTES = 16 * 1024

        fun create(): CryptoVaultED25519AndroidKeyStore = CryptoVaultED25519AndroidKeyStore()
    }

    /** Creates a key pair under [keyStoreAlias], replacing any key already there, and returns its public key. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun generateKey(
        keyStoreAlias: String,
        protection: KeyProtection = KeyProtection(),
    ): ByteArray =
        vaultCall("generate a Keystore Ed25519 key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport(protection)
            val spec =
                AndroidKeyStore.spec(
                    keyStoreAlias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                    protection,
                ) {
                    setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                    // Ed25519 hashes internally.
                    setDigests(KeyProperties.DIGEST_NONE)
                }
            val keyPair = AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
            Curve25519.rawPublicKey(keyPair.public.encoded)
        }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport()
            Curve25519.rawPublicKey(keyPair(keyStoreAlias).public.encoded)
        }

    /** Signs at most 16 KiB and returns a 64-byte signature. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore Ed25519 key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport()
            if (data.size > MAX_SIGN_INPUT_BYTES) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INVALID_ARGUMENT,
                    "Android Keystore Ed25519 signs at most $MAX_SIGN_INPUT_BYTES bytes",
                )
            }
            Signature.getInstance("Ed25519").signBytes(keyPair(keyStoreAlias).private, data)
        }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean = CryptoVaultED25519.create().verify(getPublicKey(keyStoreAlias), data, signatureBytes)

    private fun keyPair(alias: String): KeyPair =
        AndroidKeyStore.keyPair(alias, "Ed25519") { encoded, _ -> Curve25519.isEd25519(encoded) }
}
