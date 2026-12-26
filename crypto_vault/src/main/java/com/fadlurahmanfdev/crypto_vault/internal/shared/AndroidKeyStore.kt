package com.fadlurahmanfdev.crypto_vault.internal.shared

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import javax.crypto.SecretKey

internal object AndroidKeyStore {
    const val PROVIDER = "AndroidKeyStore"

    fun load(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun requireAlias(alias: String) {
        if (alias.isBlank()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY_ALIAS, "Keystore alias must not be blank")
        }
    }

    fun contains(alias: String): Boolean {
        requireAlias(alias)
        return load().containsAlias(alias)
    }

    private val creationLock = Any()

    /**
     * Runs [create] only when [alias] is free, so a key is never replaced. Keystore itself overwrites silently,
     * so the check and [create] share one lock.
     *
     * shortcut: the lock covers one process. Apps that make the same alias in two processes need a file lock.
     */
    fun <T> createNew(
        alias: String,
        create: () -> T,
    ): T =
        synchronized(creationLock) {
            if (contains(alias)) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.KEY_ALREADY_EXISTS,
                    "A Keystore entry already exists for alias \"$alias\". Delete it first to replace it.",
                )
            }
            create()
        }

    fun requireChallenge(attestationChallenge: ByteArray?) {
        if (attestationChallenge?.isEmpty() == true) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "attestationChallenge must not be empty")
        }
    }

    fun delete(alias: String) {
        requireAlias(alias)
        load().deleteEntry(alias)
    }

    fun secretKey(
        alias: String,
        algorithm: String,
    ): SecretKey {
        val key = key(alias)
        if (key !is SecretKey || !key.algorithm.equals(algorithm, ignoreCase = true)) {
            throw typeMismatch(alias, algorithm)
        }
        return key
    }

    /** Loads a key pair and checks that its public key satisfies [matches]. */
    fun keyPair(
        alias: String,
        type: String,
        matches: (encodedPublicKey: ByteArray, algorithm: String) -> Boolean,
    ): KeyPair {
        val privateKey = key(alias) as? PrivateKey ?: throw typeMismatch(alias, type)
        val publicKey = certificate(alias).publicKey
        if (!matches(publicKey.encoded, publicKey.algorithm)) throw typeMismatch(alias, type)
        return KeyPair(publicKey, privateKey)
    }

    fun certificate(alias: String): Certificate {
        requireAlias(alias)
        return load().getCertificate(alias) ?: throw notFound(alias)
    }

    /** The private or secret key under [alias]. */
    fun key(alias: String): java.security.Key {
        requireAlias(alias)
        return load().getKey(alias, null) ?: throw notFound(alias)
    }

    private fun notFound(alias: String) =
        CryptoVaultException(CryptoVaultErrorCode.KEY_NOT_FOUND, "No Android Keystore entry for alias \"$alias\"")

    private fun typeMismatch(
        alias: String,
        expected: String,
    ) = CryptoVaultException(
        CryptoVaultErrorCode.KEY_TYPE_MISMATCH,
        "Android Keystore entry \"$alias\" is not an $expected key",
    )

    /** Builds a spec for [alias] with [protection] applied, then lets [configure] add algorithm settings. */
    fun spec(
        alias: String,
        purposes: Int,
        protection: KeyProtection,
        perUseSupported: Boolean = false,
        configure: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyGenParameterSpec {
        requireAlias(alias)
        val builder = KeyGenParameterSpec.Builder(alias, purposes)
        builder.configure()
        if (protection.strongBoxBacked) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED,
                    "StrongBox requires API ${Build.VERSION_CODES.P}",
                )
            }
            builder.setIsStrongBoxBacked(true)
        }
        if (protection.unlockedDeviceRequired) requireUnlockedDevice(builder)
        UserAuthPolicy.resolve(protection, Build.VERSION.SDK_INT, perUseSupported)?.let {
            requireUserAuthentication(builder, it)
        }
        return builder.build()
    }

    private fun requireUserAuthentication(
        builder: KeyGenParameterSpec.Builder,
        settings: UserAuthSettings,
    ) {
        builder.setUserAuthenticationRequired(true)
        builder.setInvalidatedByBiometricEnrollment(settings.invalidatedByBiometricEnrollment)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val types =
                when (settings.type) {
                    UserAuthenticationType.BIOMETRIC_STRONG -> KeyProperties.AUTH_BIOMETRIC_STRONG
                    UserAuthenticationType.DEVICE_CREDENTIAL -> KeyProperties.AUTH_DEVICE_CREDENTIAL
                    UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL ->
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                }
            builder.setUserAuthenticationParameters(settings.timeoutSeconds, types)
        } else {
            // -1 is how these versions say "every use".
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(settings.timeoutSeconds.takeIf { it > 0 } ?: -1)
        }
    }

    private fun requireUnlockedDevice(builder: KeyGenParameterSpec.Builder) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                "unlockedDeviceRequired needs API ${Build.VERSION_CODES.P}",
            )
        }
        builder.setUnlockedDeviceRequired(true)
    }

    fun generateKeyPair(
        algorithm: String,
        spec: KeyGenParameterSpec,
    ): KeyPair {
        val generator = KeyPairGenerator.getInstance(algorithm, PROVIDER)
        generator.initialize(spec)
        return generator.generateKeyPair()
    }
}
