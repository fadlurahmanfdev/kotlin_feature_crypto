package com.fadlurahmanfdev.crypto_vault.internal.shared

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import java.security.KeyFactory
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/** Reads what Android Keystore says about a key. Shared by every Keystore key type. */
internal object KeystoreKeyInfo {
    /**
     * Reads the [KeyInfo] of [privateKey]. Some key types report an algorithm name that the provider's
     * `KeyFactory` does not list, so `EC` is the second try.
     */
    fun of(privateKey: PrivateKey): KeyInfo {
        val factory =
            try {
                KeyFactory.getInstance(privateKey.algorithm, AndroidKeyStore.PROVIDER)
            } catch (expectedUnknownName: NoSuchAlgorithmException) {
                KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, AndroidKeyStore.PROVIDER)
            }
        return factory.getKeySpec(privateKey, KeyInfo::class.java)
    }

    fun level(privateKey: PrivateKey): KeyProtectionLevel = level(of(privateKey))

    fun level(secretKey: SecretKey): KeyProtectionLevel {
        val factory = SecretKeyFactory.getInstance(secretKey.algorithm, AndroidKeyStore.PROVIDER)
        return level(factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo)
    }

    @Suppress("DEPRECATION")
    fun level(info: KeyInfo): KeyProtectionLevel =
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
}
