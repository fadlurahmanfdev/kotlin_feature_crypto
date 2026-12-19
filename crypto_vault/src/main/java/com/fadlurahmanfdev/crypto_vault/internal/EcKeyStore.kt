package com.fadlurahmanfdev.crypto_vault.internal

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import java.security.KeyFactory
import java.security.KeyPair
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec

/** EC P-256 keys in Android Keystore. A key has exactly one purpose: signing, or key agreement. */
internal object EcKeyStore {
    /** The purposes that Crypto Vault tells apart. A key may have exactly one of them. */
    private const val EXCLUSIVE_PURPOSES = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_AGREE_KEY

    /** Creates a key for [purpose] and returns its public key. Never replaces a key. */
    fun generate(
        alias: String,
        purpose: Int,
        options: ECKeyOptions,
    ): ByteArray {
        if (AndroidKeyStore.contains(alias)) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.KEY_ALREADY_EXISTS,
                "A Keystore entry already exists for alias \"$alias\". Delete it first to replace it.",
            )
        }
        if (options.attestationChallenge?.isEmpty() == true) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "attestationChallenge must not be empty")
        }
        val spec =
            AndroidKeyStore.spec(alias, purpose, options.protection) {
                setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                if (purpose == KeyProperties.PURPOSE_SIGN) setDigests(KeyProperties.DIGEST_SHA256)
                options.attestationChallenge?.let { setAttestationChallenge(it) }
            }
        val generated = AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
        return publicKey(alias, generated.public.encoded).encoded
    }

    /** The public key under [alias], checked to be a P-256 key. */
    fun publicKey(alias: String): P256PublicKey = publicKey(alias, AndroidKeyStore.certificate(alias).publicKey.encoded)

    /**
     * Loads the key pair under [alias] and checks that it is a P-256 key made for [purpose] only. A key of
     * another type or another purpose is `KEY_TYPE_MISMATCH`.
     */
    fun keyPair(
        alias: String,
        purpose: Int,
    ): KeyPair {
        val pair = AndroidKeyStore.keyPair(alias, "EC P-256") { _, _ -> true }
        val publicKey = publicKey(alias, pair.public.encoded)
        val purposes = keyInfo(pair.private).purposes and EXCLUSIVE_PURPOSES
        if (purposes != purpose) {
            throw mismatch(alias, "is not an EC P-256 key for ${purposeName(purpose)} only")
        }
        return KeyPair(publicKey.key, pair.private)
    }

    fun info(
        alias: String,
        purpose: Int,
    ): ECKeyInfo = ECKeyInfo(level(keyInfo(keyPair(alias, purpose).private)))

    private fun publicKey(
        alias: String,
        encoded: ByteArray,
    ): P256PublicKey =
        try {
            P256.decodePublicKey(encoded)
        } catch (e: CryptoVaultException) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.KEY_TYPE_MISMATCH,
                "Android Keystore entry \"$alias\" is not an EC P-256 key",
                e,
            )
        }

    private fun keyInfo(privateKey: PrivateKey): KeyInfo =
        KeyFactory.getInstance(privateKey.algorithm, AndroidKeyStore.PROVIDER)
            .getKeySpec(privateKey, KeyInfo::class.java)

    @Suppress("DEPRECATION")
    private fun level(info: KeyInfo): KeyProtectionLevel =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyProtectionLevel.STRONG_BOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeyProtectionLevel.TRUSTED_ENVIRONMENT
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeyProtectionLevel.SECURE_HARDWARE
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeyProtectionLevel.SOFTWARE
                else -> KeyProtectionLevel.UNKNOWN
            }
        } else if (info.isInsideSecureHardware) {
            KeyProtectionLevel.SECURE_HARDWARE
        } else {
            KeyProtectionLevel.SOFTWARE
        }

    private fun purposeName(purpose: Int) = if (purpose == KeyProperties.PURPOSE_SIGN) "signing" else "key agreement"

    private fun mismatch(
        alias: String,
        what: String,
    ) = CryptoVaultException(
        CryptoVaultErrorCode.KEY_TYPE_MISMATCH,
        "Android Keystore entry \"$alias\" $what. Delete it and generate a new key.",
    )
}
