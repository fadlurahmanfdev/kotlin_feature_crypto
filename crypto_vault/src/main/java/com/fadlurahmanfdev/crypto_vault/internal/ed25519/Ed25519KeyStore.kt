package com.fadlurahmanfdev.crypto_vault.internal.ed25519

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.shared.KeystoreKeyInfo
import com.fadlurahmanfdev.crypto_vault.internal.shared.SignInput
import com.fadlurahmanfdev.crypto_vault.internal.shared.signData
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPair
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Ed25519 signing keys in Android Keystore (API 33 and above). */
internal object Ed25519KeyStore {
    /** The most that Keystore signs in one call. */
    const val MAX_MESSAGE_BYTES = 16 * 1024

    /** Creates a signing key and returns its 32-byte public key. Never replaces a key. */
    fun generate(
        alias: String,
        options: Ed25519KeyOptions,
    ): ByteArray {
        AndroidKeyStore.requireAlias(alias)
        Curve25519.requireKeystoreSupport(options.protection)
        return AndroidKeyStore.createNew(alias) {
            AndroidKeyStore.requireChallenge(options.attestationChallenge)
            val spec =
                AndroidKeyStore.spec(alias, KeyProperties.PURPOSE_SIGN, options.protection, perUseSupported = true) {
                    setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                    // Ed25519 hashes inside the algorithm.
                    setDigests(KeyProperties.DIGEST_NONE)
                    options.attestationChallenge?.let { setAttestationChallenge(it) }
                }
            val generated =
                try {
                    AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
                } catch (e: InvalidAlgorithmParameterException) {
                    // Keystore also uses it for "no biometric enrolled", which is not about the algorithm.
                    if (e.cause is IllegalStateException) throw e
                    throw CryptoVaultException(
                        CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                        "This device cannot make Ed25519 keys in Android Keystore",
                        e,
                    )
                }
            Curve25519.rawPublicKey(generated.public.encoded)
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
        data: ByteArray,
    ): ByteArray {
        requireMessage(data)
        return signer(alias).signData(data)
    }

    fun signer(alias: String): Signature = Signature.getInstance("Ed25519").apply { initSign(keyPair(alias).private) }

    fun requireMessage(data: ByteArray) {
        SignInput.requireSize(data)
        if (data.size > MAX_MESSAGE_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Android Keystore signs at most $MAX_MESSAGE_BYTES bytes in one call, but the data is " +
                    "${data.size} bytes. Sign a hash of the data instead.",
            )
        }
    }
}
