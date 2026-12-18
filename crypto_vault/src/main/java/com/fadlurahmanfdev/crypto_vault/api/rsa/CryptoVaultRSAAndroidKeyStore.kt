package com.fadlurahmanfdev.crypto_vault.api.rsa

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.RsaAlgorithms
import com.fadlurahmanfdev.crypto_vault.internal.signBytes
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.internal.verifyBytes
import com.fadlurahmanfdev.crypto_vault.model.RSAEncryptionPadding
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.RSASignaturePadding
import java.security.KeyPair

/** RSA with private keys that never leave Android Keystore. Public keys are X.509 DER. */
class CryptoVaultRSAAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val ALGORITHM = "RSA"

        fun create(): CryptoVaultRSAAndroidKeyStore = CryptoVaultRSAAndroidKeyStore()
    }

    /** Creates a key pair under [keyStoreAlias], replacing any key already there, and returns its public key. */
    fun generateKey(
        keyStoreAlias: String,
        options: RSAKeyOptions = RSAKeyOptions(),
    ): ByteArray =
        vaultCall("generate a Keystore RSA key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            RsaAlgorithms.requireKeySize(options.keySize)
            val spec =
                AndroidKeyStore.spec(
                    keyStoreAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT or
                        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                    options.protection,
                ) {
                    setKeySize(options.keySize)
                    setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                    setEncryptionPaddings(
                        when (options.encryptionPadding) {
                            RSAEncryptionPadding.OAEP_SHA256 -> KeyProperties.ENCRYPTION_PADDING_RSA_OAEP
                            RSAEncryptionPadding.PKCS1 -> KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1
                        },
                    )
                    setSignaturePaddings(
                        when (options.signaturePadding) {
                            RSASignaturePadding.PSS -> KeyProperties.SIGNATURE_PADDING_RSA_PSS
                            RSASignaturePadding.PKCS1 -> KeyProperties.SIGNATURE_PADDING_RSA_PKCS1
                        },
                    )
                }
            AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_RSA, spec).public.encoded
        }

    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { keyPair(keyStoreAlias).public.encoded }

    fun encrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
        padding: RSAEncryptionPadding = RSAEncryptionPadding.OAEP_SHA256,
    ): ByteArray =
        vaultCall("encrypt with the Keystore RSA key") {
            // Re-parsed so that encryption with the public key never asks for user authentication.
            val publicKey = Keys.publicKey(ALGORITHM, keyPair(keyStoreAlias).public.encoded)
            RsaAlgorithms.encrypt(publicKey, plainTextBytes, padding)
        }

    fun decrypt(
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        padding: RSAEncryptionPadding = RSAEncryptionPadding.OAEP_SHA256,
    ): ByteArray =
        vaultCall("decrypt with the Keystore RSA key") {
            RsaAlgorithms.decrypt(keyPair(keyStoreAlias).private, encryptedBytes, padding)
        }

    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
        padding: RSASignaturePadding = RSASignaturePadding.PSS,
    ): ByteArray =
        vaultCall("sign with the Keystore RSA key") {
            RsaAlgorithms.signature(padding).signBytes(keyPair(keyStoreAlias).private, data)
        }

    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
        padding: RSASignaturePadding = RSASignaturePadding.PSS,
    ): Boolean =
        vaultCall("verify with the Keystore RSA key") {
            val publicKey = Keys.publicKey(ALGORITHM, keyPair(keyStoreAlias).public.encoded)
            RsaAlgorithms.signature(padding).verifyBytes(publicKey, data, signatureBytes)
        }

    private fun keyPair(alias: String): KeyPair =
        AndroidKeyStore.keyPair(alias, ALGORITHM) { _, algorithm -> algorithm == ALGORITHM }
}
