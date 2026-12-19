package com.fadlurahmanfdev.crypto_vault.api.ecdh

import android.os.Build
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.EcKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.EcdhOps
import com.fadlurahmanfdev.crypto_vault.internal.EcdhRequest
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.ECDHRole
import com.fadlurahmanfdev.crypto_vault.model.ECKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import javax.crypto.KeyAgreement

/**
 * ECDH key agreement on NIST P-256 with a private key that never leaves Android Keystore, then HKDF-SHA256.
 * Needs Android 12 (API 31). Older versions throw `ALGORITHM_NOT_SUPPORTED`; use [CryptoVaultECDH] there with
 * a short-lived key. The key derivation and the rules are the same as in [CryptoVaultECDH]: read them there.
 *
 * Use this class when the device is the long-lived side of the exchange. A key made here can only agree on
 * secrets. Do not use the same alias for signing: use `CryptoVaultECDSAAndroidKeyStore` with another alias.
 * Keystore does not derive keys, so the raw secret is in app memory for a moment. It is wiped at once.
 * Keystore keys do not survive an app reinstall or a device restore, and a key can be invalidated.
 */
class CryptoVaultECDHAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val PURPOSE = KeyProperties.PURPOSE_AGREE_KEY

        /** Creates a vault. */
        fun create(): CryptoVaultECDHAndroidKeyStore = CryptoVaultECDHAndroidKeyStore()
    }

    /**
     * Creates a P-256 key agreement key under [keyStoreAlias] and returns its public key. Throws
     * `KEY_ALREADY_EXISTS` when the alias is taken. Call [deleteKey] first to replace a key.
     */
    @RequiresApi(Build.VERSION_CODES.S)
    fun generateKey(
        keyStoreAlias: String,
        options: ECKeyOptions = ECKeyOptions(),
    ): ByteArray =
        vaultCall("generate a Keystore ECDH key") {
            requireSupport()
            EcKeyStore.generate(keyStoreAlias, PURPOSE, options)
        }

    /**
     * Returns the public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a key
     * that is not a P-256 key agreement key.
     */
    @RequiresApi(Build.VERSION_CODES.S)
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") {
            requireSupport()
            EcKeyStore.keyPair(keyStoreAlias, PURPOSE)
            EcKeyStore.publicKey(keyStoreAlias).encoded
        }

    /** Tells where the private key is kept. Send it with the public key when you register the key. */
    @RequiresApi(Build.VERSION_CODES.S)
    fun getKeyInfo(keyStoreAlias: String): ECKeyInfo =
        vaultCall("read the key info") {
            requireSupport()
            EcKeyStore.info(keyStoreAlias, PURPOSE)
        }

    /**
     * Agrees on a secret with the peer using the key under [keyStoreAlias], derives a 32-byte AES key and
     * returns it. The parameters are the same as in [CryptoVaultECDH.deriveAESKey].
     */
    @RequiresApi(Build.VERSION_CODES.S)
    fun deriveAESKey(
        keyStoreAlias: String,
        peerPublicKeyBytes: ByteArray,
        role: ECDHRole,
        contextBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("derive a key with the Keystore ECDH key") {
            requireSupport()
            val pair = EcKeyStore.keyPair(keyStoreAlias, PURPOSE)
            EcdhOps.deriveKey(
                KeyAgreement.getInstance("ECDH", AndroidKeyStore.PROVIDER),
                pair.private,
                EcKeyStore.publicKey(keyStoreAlias),
                EcdhRequest(peerPublicKeyBytes, role, contextBytes, saltBytes),
            )
        }

    private fun requireSupport() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                "ECDH in Android Keystore requires API ${Build.VERSION_CODES.S}",
            )
        }
    }
}
