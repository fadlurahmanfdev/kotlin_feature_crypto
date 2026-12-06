package com.fadlurahmanfdev.crypto_vault.internal.x25519

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.domain.contracts.KeyManager
import com.fadlurahmanfdev.crypto_vault.domain.contracts.X25519AndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.DefaultKeyManager
import com.fadlurahmanfdev.crypto_vault.internal.core.CryptoVaultExceptionCodes
import com.fadlurahmanfdev.crypto_vault.internal.curve25519.Curve25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.ec.EcECIES
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement
import javax.crypto.SecretKey

internal class DefaultX25519AndroidKeyStoreOperation internal constructor(
    private val keyManager: KeyManager,
) : X25519AndroidKeyStoreOperation {
    companion object {
        fun create(): X25519AndroidKeyStoreOperation {
            return DefaultX25519AndroidKeyStoreOperation(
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
        Curve25519KeyStore.requireApi(algorithmLabel = "X25519")
        Curve25519KeyStore.rejectStrongBox(strongBoxBacked)
        val purposes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            KeyProperties.PURPOSE_AGREE_KEY
        } else {
            throw CryptoVaultExceptionCodes.algorithmNotSupported(
                message = "X25519 Android Keystore requires API ${Curve25519KeyStore.MIN_API} or higher",
            )
        }
        return try {
            val parameterSpec = KeyGenParameterSpec.Builder(keyStoreAlias, purposes).apply {
                setAlgorithmParameterSpec(ECGenParameterSpec(X25519Transformation.CURVE_NAME))
            }
                .apply(keyGenParameterSpecBuilder)
                .build()

            val keyPairGenerator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                Curve25519KeyStore.KEY_PROVIDER,
            )
            keyPairGenerator.initialize(parameterSpec)
            keyPairGenerator.generateKeyPair()
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to generate X25519 key in Android Keystore: ${e.message}",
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
        if (!Curve25519KeyStore.isX25519(keyPair.public)) {
            throw CryptoVaultExceptionCodes.keyTypeMismatch(
                message = "Android Keystore key for alias \"$keyStoreAlias\" is " +
                    "\"${keyPair.public.algorithm}\", expected \"X25519\"",
            )
        }
        return keyPair
    }

    override fun isKeyExist(keyStoreAlias: String): Boolean = keyManager.isKeyExist(keyStoreAlias)

    override fun deleteKey(keyStoreAlias: String) = keyManager.deleteKey(keyStoreAlias)

    override fun generateSharedSecret(
        privateKey: PrivateKey,
        publicKey: PublicKey,
    ): ByteArray {
        Curve25519KeyStore.requireApi(algorithmLabel = "X25519")
        return try {
            val keyAgreement = KeyAgreement.getInstance(X25519Transformation.KEY_AGREEMENT_ALGORITHM)
            keyAgreement.init(privateKey)
            keyAgreement.doPhase(publicKey, true)
            keyAgreement.generateSecret()
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to run X25519 key agreement: ${e.message}",
            )
        }
    }

    override fun deriveAESKey(
        sharedSecretBytes: ByteArray,
        saltBytes: ByteArray,
        infoBytes: ByteArray,
    ): SecretKey {
        return try {
            EcECIES.deriveAesKey(
                sharedSecretBytes = sharedSecretBytes,
                saltBytes = saltBytes,
                infoBytes = infoBytes,
            )
        } catch (e: CryptoVaultException) {
            throw e
        } catch (e: Throwable) {
            throw Curve25519KeyStore.mapFailure(
                error = e,
                fallbackMessage = "Failed to derive AES key from X25519 shared secret: ${e.message}",
            )
        }
    }
}
