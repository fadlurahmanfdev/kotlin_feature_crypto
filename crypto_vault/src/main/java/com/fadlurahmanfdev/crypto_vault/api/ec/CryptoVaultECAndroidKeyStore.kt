package com.fadlurahmanfdev.crypto_vault.api.ec

import android.os.Build
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.Ecdh
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.signBytes
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.internal.verifyBytes
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import java.security.KeyPair
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/**
 * EC P-256 with private keys that never leave Android Keystore. Public keys are X.509 DER,
 * signatures DER-encoded ECDSA with SHA-256. Key agreement needs API 31.
 */
class CryptoVaultECAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val ALGORITHM = "EC"

        fun create(): CryptoVaultECAndroidKeyStore = CryptoVaultECAndroidKeyStore()
    }

    /** Creates a key pair under [keyStoreAlias], replacing any key already there, and returns its public key. */
    fun generateKey(
        keyStoreAlias: String,
        protection: KeyProtection = KeyProtection(),
    ): ByteArray =
        vaultCall("generate a Keystore EC key") {
            var purposes = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                purposes = purposes or KeyProperties.PURPOSE_AGREE_KEY
            }
            val spec =
                AndroidKeyStore.spec(keyStoreAlias, purposes, protection) {
                    setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                }
            AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec).public.encoded
        }

    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { keyPair(keyStoreAlias).public.encoded }

    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore EC key") {
            signature().signBytes(keyPair(keyStoreAlias).private, data)
        }

    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore EC key") {
            val publicKey = Keys.publicKey(ALGORITHM, keyPair(keyStoreAlias).public.encoded)
            signature().verifyBytes(publicKey, data, signatureBytes)
        }

    /**
     * ECDH with the peer's public key, then HKDF-SHA256. Returns a 32-byte AES key.
     *
     * @param infoBytes required and not empty. HKDF context that your app chooses to say what the key is
     *   for, such as `"com.example.chat/v1/session-key"`. It is not secret, but both sides must pass the
     *   same bytes. Use a different value for each purpose.
     * @param saltBytes optional. Both sides must pass the same bytes.
     */
    @RequiresApi(Build.VERSION_CODES.S)
    fun deriveAESKey(
        keyStoreAlias: String,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray,
    ): ByteArray =
        vaultCall("derive a key with the Keystore EC key") {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                    "ECDH in Android Keystore requires API ${Build.VERSION_CODES.S}",
                )
            }
            Ecdh.deriveKey(
                KeyAgreement.getInstance("ECDH", AndroidKeyStore.PROVIDER),
                keyPair(keyStoreAlias).private,
                Keys.publicKey(ALGORITHM, peerPublicKeyBytes),
                saltBytes,
                infoBytes,
            )
        }

    // Ed25519 and X25519 keys also report "EC", so they are excluded by their encoding.
    private fun keyPair(alias: String): KeyPair =
        AndroidKeyStore.keyPair(alias, "EC P-256") { encoded, algorithm ->
            algorithm == ALGORITHM && !Curve25519.isEd25519(encoded) && !Curve25519.isX25519(encoded)
        }

    private fun signature() = Signature.getInstance("SHA256withECDSA")
}
