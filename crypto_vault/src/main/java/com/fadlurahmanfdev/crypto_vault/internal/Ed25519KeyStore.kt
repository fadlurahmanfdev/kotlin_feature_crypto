package com.fadlurahmanfdev.crypto_vault.internal

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPair
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Ed25519 signing keys in Android Keystore (API 33 and above). */
internal object Ed25519KeyStore {
    /** The most that Keystore signs in one call. It counts the whole message, with the label and lengths. */
    const val MAX_MESSAGE_BYTES = 16 * 1024

    /** Creates a signing key and returns its 32-byte public key. Never replaces a key. */
    fun generate(
        alias: String,
        options: Ed25519KeyOptions,
    ): ByteArray {
        AndroidKeyStore.requireAlias(alias)
        Curve25519.requireKeystoreSupport(options.protection)
        requireNewAlias(alias)
        requireChallenge(options)
        val spec =
            AndroidKeyStore.spec(alias, KeyProperties.PURPOSE_SIGN, options.protection) {
                setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                // Ed25519 hashes inside the algorithm.
                setDigests(KeyProperties.DIGEST_NONE)
                options.attestationChallenge?.let { setAttestationChallenge(it) }
            }
        val generated =
            try {
                AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
            } catch (e: InvalidAlgorithmParameterException) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                    "This device cannot make Ed25519 keys in Android Keystore",
                    e,
                )
            }
        return Curve25519.rawPublicKey(generated.public.encoded)
    }

    private fun requireNewAlias(alias: String) {
        if (AndroidKeyStore.contains(alias)) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.KEY_ALREADY_EXISTS,
                "A Keystore entry already exists for alias \"$alias\". Delete it first to replace it.",
            )
        }
    }

    private fun requireChallenge(options: Ed25519KeyOptions) {
        if (options.attestationChallenge?.isEmpty() == true) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "attestationChallenge must not be empty")
        }
    }

    /** The key pair under [alias]. A key of another type, such as an EC key, is `KEY_TYPE_MISMATCH`. */
    fun keyPair(alias: String): KeyPair {
        Curve25519.requireKeystoreSupport()
        return AndroidKeyStore.keyPair(alias, "Ed25519") { encoded, _ -> Curve25519.isEd25519(encoded) }
    }

    fun publicKey(alias: String): ByteArray = Curve25519.rawPublicKey(keyPair(alias).public.encoded)

    fun info(alias: String): Ed25519KeyInfo = Ed25519KeyInfo(KeystoreKeyInfo.level(keyPair(alias).private))

    fun sign(
        alias: String,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val message = Ed25519Ops.message(contextBytes, data)
        if (message.size > MAX_MESSAGE_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Android Keystore signs at most $MAX_MESSAGE_BYTES bytes of message, including " +
                    "${message.size - data.size} bytes of label, context and lengths, but the message is " +
                    "${message.size} bytes. Sign a hash of the data instead.",
            )
        }
        return Signature.getInstance("Ed25519").signBytes(keyPair(alias).private, message)
    }
}
