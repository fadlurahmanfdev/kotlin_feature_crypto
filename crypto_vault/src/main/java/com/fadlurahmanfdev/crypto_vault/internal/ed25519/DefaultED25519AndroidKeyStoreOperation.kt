package com.fadlurahmanfdev.crypto_vault.internal.ed25519

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.domain.contracts.ED25519AndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.domain.contracts.KeyManager
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.DefaultKeyManager
import com.fadlurahmanfdev.crypto_vault.internal.core.CryptoVaultExceptionCodes
import com.fadlurahmanfdev.crypto_vault.internal.curve25519.Curve25519KeyStore
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.spec.ECGenParameterSpec

internal class DefaultED25519AndroidKeyStoreOperation internal constructor(
    private val keyManager: KeyManager,
) : ED25519AndroidKeyStoreOperation {
    companion object {
        fun create(): ED25519AndroidKeyStoreOperation {
            return DefaultED25519AndroidKeyStoreOperation(
                keyManager = DefaultKeyManager.create(),
            )
        }
    }

    override fun generateKey(
        keyStoreAlias: String,
        strongBoxBacked: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyPair {
        if (keyStoreAlias.isBlank()) {
            throw CryptoVaultExceptionCodes.invalidKeyAlias(
                message = "Keystore alias must not be blank",
            )
        }
        Curve25519KeyStore.requireApi(algorithmLabel = "Ed25519")
        Curve25519KeyStore.rejectStrongBox(strongBoxBacked)
        return try {
            val parameterSpec = KeyGenParameterSpec.Builder(
                keyStoreAlias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            ).apply {
                setAlgorithmParameterSpec(ECGenParameterSpec(Ed25519Transformation.CURVE_NAME))
                setDigests(KeyProperties.DIGEST_NONE)
            }
                .apply(keyGenParameterSpecBuilder)
                .build()

            val keyPairGenerator = KeyPairGenerator.getInstance(
                Ed25519Transformation.KEY_ALGORITHM,
                Curve25519KeyStore.KEY_PROVIDER,
            )
            keyPairGenerator.initialize(parameterSpec)
            keyPairGenerator.generateKeyPair()
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to generate Ed25519 key in Android Keystore: ${e.message}",
            )
        }
    }

    override fun getKey(keyStoreAlias: String): KeyPair {
        if (!keyManager.isKeyExist(keyStoreAlias)) {
            throw CryptoVaultExceptionCodes.keyNotFound(
                message = "Android Keystore key was not found for alias \"$keyStoreAlias\"",
            )
        }
        val keyPair = keyManager.getKeyPair(keyStoreAlias)
        if (!Curve25519KeyStore.isEd25519(keyPair.public)) {
            throw CryptoVaultExceptionCodes.keyTypeMismatch(
                message = "Android Keystore key for alias \"$keyStoreAlias\" is " +
                    "\"${keyPair.public.algorithm}\", expected \"Ed25519\"",
            )
        }
        return keyPair
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean = keyManager.isKeyExist(keyStoreAlias)

    override fun deleteKey(keyStoreAlias: String) = keyManager.deleteKey(keyStoreAlias)

    override fun sign(
        privateKey: PrivateKey,
        plainTextBytes: ByteArray,
    ): ByteArray {
        if (plainTextBytes.size > Ed25519Transformation.MAX_SIGN_INPUT_BYTES) {
            throw CryptoVaultExceptionCodes.unknown(
                message = "Ed25519 Android Keystore can sign at most " +
                    "${Ed25519Transformation.MAX_SIGN_INPUT_BYTES} bytes",
            )
        }
        return try {
            val signer = Signature.getInstance(Ed25519Transformation.SIGNATURE_ALGORITHM)
            signer.initSign(privateKey)
            signer.update(plainTextBytes)
            signer.sign()
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to sign with Android Keystore Ed25519 key: ${e.message}",
            )
        }
    }

    override fun verify(
        publicKey: PublicKey,
        signatureBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): Boolean {
        return try {
            val verifier = Signature.getInstance(Ed25519Transformation.SIGNATURE_ALGORITHM)
            verifier.initVerify(publicKey)
            verifier.update(plainTextBytes)
            verifier.verify(signatureBytes)
        } catch (e: SignatureException) {
            false
        } catch (e: IllegalArgumentException) {
            false
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to verify Android Keystore Ed25519 signature: ${e.message}",
            )
        }
    }
}
