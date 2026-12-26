package com.fadlurahmanfdev.crypto_vault.api.signing

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultSignatureOperation
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaPssOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.SignInput
import com.fadlurahmanfdev.crypto_vault.internal.shared.signData
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import java.security.interfaces.RSAPublicKey

/**
 * RSA-PSS signatures with a private key that never leaves Android Keystore. A signature from this class can be
 * checked by [CryptoVaultRSAPSS] and by any other RSA-PSS verifier. The scheme is the same as in
 * [CryptoVaultRSAPSS].
 *
 * What this class does (flow):
 * - Works on every supported Android version.
 * - Makes a key that can only sign with PSS. Use
 *   [com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore] with another alias to
 *   decrypt.
 * - Signs exactly the bytes you pass.
 * - Makes the key with [RSAKeyOptions.keySize] first, and with [RSAKeyOptions.fallbackKeySize] when the device
 *   cannot. [getKeyInfo] tells the real size.
 * - Refuses an alias that is taken in [generateKey].
 * - [verify] works with the key under your alias only. To handle a signature of a peer, pass the peer's
 *   public key bytes to [CryptoVaultRSAPSS.verify]. Any party can call either class.
 *
 * Your app decides (contract):
 * - What the signed bytes hold, where the public key of the signer comes from, and how to stop replay. Read
 *   [CryptoVaultRSAPSS] for the details.
 * - Whether a smaller fallback key is acceptable for a flow. Send the real size and the protection level with
 *   the public key.
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated (for example when the screen lock is removed). Plan how to register a new public
 *   key.
 */
class CryptoVaultRSAPSSAndroidKeyStore private constructor() : CryptoVaultKeyStoreManager() {
    companion object {
        private const val PURPOSE = KeyProperties.PURPOSE_SIGN

        /** Creates a vault. */
        fun create(): CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore()
    }

    /**
     * Creates a signing key under [keyStoreAlias] and returns its public key. Generation takes seconds on a
     * phone: do it once, off the main thread.
     *
     * The key is made with [RSAKeyOptions.keySize] first. When the device cannot make that, it is made with
     * [RSAKeyOptions.fallbackKeySize], if there is one. Read the real size with [getKeyInfo].
     *
     * Throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key cannot be lost by mistake. Call
     * [deleteKey] first when you want to replace a key.
     */
    fun generateKey(
        keyStoreAlias: String,
        options: RSAKeyOptions = RSAKeyOptions(),
    ): ByteArray = vaultCall("generate a Keystore RSA key") { RsaKeyStore.generate(keyStoreAlias, PURPOSE, options) }

    /**
     * Returns the public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a key that
     * is not an RSA key for PSS signing only.
     */
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public.encoded }

    /** Tells the real size of the key and where the private key is kept. Send it with the public key. */
    fun getKeyInfo(keyStoreAlias: String): RSAKeyInfo =
        vaultCall("read the key info") { RsaKeyStore.info(keyStoreAlias, PURPOSE) }

    /**
     * Signs [data] with the key under [keyStoreAlias], as in [CryptoVaultRSAPSS.sign].
     */
    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore RSA key") {
            RsaPssOps.sign(RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).private, data)
        }

    /** Checks a signature with the public key under [keyStoreAlias], as in [CryptoVaultRSAPSS.verify]. */
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore RSA key") {
            val publicKey = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public as RSAPublicKey
            RsaPssOps.verify(publicKey, data, signatureBytes)
        }

    /**
     * Starts [sign] for a key that needs the user to authenticate.
     * [CryptoVaultSignatureOperation.finish] returns the same
     * signature format as [sign]. [data] is copied now, so what the user approves cannot change later.
     */
    fun initSign(
        keyStoreAlias: String,
        data: ByteArray,
    ): CryptoVaultSignatureOperation =
        vaultCall("start to sign with the Keystore RSA key") {
            SignInput.requireSize(data)
            val input = data.copyOf()
            val signature = RsaPssOps.signer(RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).private)
            CryptoVaultSignatureOperation(signature, "sign with the Keystore RSA key") { it.signData(input) }
        }
}
