package com.fadlurahmanfdev.crypto_vault.internal.rsa

import android.os.Build
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.KeystoreKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPair
import java.security.ProviderException
import java.security.interfaces.RSAPublicKey

/**
 * RSA keys in Android Keystore. A key has exactly one purpose: decryption with OAEP, or signing with PSS.
 */
internal object RsaKeyStore {
    /** The purposes that Crypto Vault tells apart. A key may have exactly one of them. */
    private const val EXCLUSIVE_PURPOSES = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_DECRYPT

    /** Creates a key for [purpose] and returns its public key. Never replaces a key. */
    fun generate(
        alias: String,
        purpose: Int,
        options: RSAKeyOptions,
    ): ByteArray {
        if (AndroidKeyStore.contains(alias)) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.KEY_ALREADY_EXISTS,
                "A Keystore entry already exists for alias \"$alias\". Delete it first to replace it.",
            )
        }
        requireOptions(options)
        val generated =
            try {
                generateKeyPair(alias, purpose, options, options.keySize)
            } catch (e: ProviderException) {
                generateFallback(alias, purpose, options, e)
            } catch (e: InvalidAlgorithmParameterException) {
                generateFallback(alias, purpose, options, e)
            }
        return RsaKeys.decodePublicKey(generated.public.encoded).encoded
    }

    /** The public key under [alias], checked to be an RSA key. */
    fun publicKey(alias: String): RSAPublicKey = publicKey(alias, AndroidKeyStore.certificate(alias).publicKey.encoded)

    /**
     * Loads the key pair under [alias] and checks that it is an RSA key made for [purpose] only, with the
     * padding that goes with it. A key of another type or another purpose is `KEY_TYPE_MISMATCH`.
     */
    fun keyPair(
        alias: String,
        purpose: Int,
    ): KeyPair {
        val pair = AndroidKeyStore.keyPair(alias, "RSA") { _, algorithm -> algorithm == RsaKeys.ALGORITHM }
        val publicKey = publicKey(alias, pair.public.encoded)
        val info = KeystoreKeyInfo.of(pair.private)
        val paddingFits =
            if (purpose == KeyProperties.PURPOSE_DECRYPT) {
                KeyProperties.ENCRYPTION_PADDING_RSA_OAEP in info.encryptionPaddings
            } else {
                KeyProperties.SIGNATURE_PADDING_RSA_PSS in info.signaturePaddings
            }
        if ((info.purposes and EXCLUSIVE_PURPOSES) != purpose || !paddingFits) {
            throw mismatch(alias, "is not an RSA key for ${purposeName(purpose)} only")
        }
        return KeyPair(publicKey, pair.private)
    }

    fun info(
        alias: String,
        purpose: Int,
    ): RSAKeyInfo {
        val pair = keyPair(alias, purpose)
        return RSAKeyInfo((pair.public as RSAPublicKey).modulus.bitLength(), KeystoreKeyInfo.level(pair.private))
    }

    private fun generateFallback(
        alias: String,
        purpose: Int,
        options: RSAKeyOptions,
        cause: Exception,
    ): KeyPair {
        val fallback = options.fallbackKeySize ?: throw cause
        return generateKeyPair(alias, purpose, options, fallback)
    }

    private fun generateKeyPair(
        alias: String,
        purpose: Int,
        options: RSAKeyOptions,
        keySize: Int,
    ): KeyPair {
        val spec =
            AndroidKeyStore.spec(alias, purpose, options.protection) {
                setKeySize(keySize)
                setDigests(KeyProperties.DIGEST_SHA256)
                if (purpose == KeyProperties.PURPOSE_DECRYPT) {
                    setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    // Without this the key allows SHA-1 only. The OAEP class refuses older versions first.
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                        setMgf1Digests(KeyProperties.DIGEST_SHA256)
                    }
                } else {
                    setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                }
                options.attestationChallenge?.let { setAttestationChallenge(it) }
            }
        return AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_RSA, spec)
    }

    private fun requireOptions(options: RSAKeyOptions) {
        RsaKeys.requireKeySize(options.keySize)
        options.fallbackKeySize?.let { fallback ->
            RsaKeys.requireKeySize(fallback)
            if (fallback >= options.keySize) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INVALID_ARGUMENT,
                    "fallbackKeySize ($fallback) must be smaller than keySize (${options.keySize})",
                )
            }
        }
        if (options.attestationChallenge?.isEmpty() == true) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "attestationChallenge must not be empty")
        }
    }

    private fun publicKey(
        alias: String,
        encoded: ByteArray,
    ): RSAPublicKey =
        try {
            RsaKeys.decodePublicKey(encoded)
        } catch (e: CryptoVaultException) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.KEY_TYPE_MISMATCH,
                "Android Keystore entry \"$alias\" is not a supported RSA key",
                e,
            )
        }

    private fun purposeName(purpose: Int) =
        if (purpose == KeyProperties.PURPOSE_DECRYPT) "OAEP decryption" else "PSS signing"

    private fun mismatch(
        alias: String,
        what: String,
    ) = CryptoVaultException(
        CryptoVaultErrorCode.KEY_TYPE_MISMATCH,
        "Android Keystore entry \"$alias\" $what. Delete it and generate a new key.",
    )
}
