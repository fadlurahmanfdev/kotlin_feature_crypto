package com.fadlurahmanfdev.crypto_vault.domain.contracts

import android.security.keystore.KeyGenParameterSpec
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import javax.crypto.SecretKey

/**
 * Internal contract for Android Keystore X25519 key agreement.
 */
interface X25519AndroidKeyStoreOperation {
    fun generateKey(
        keyStoreAlias: String,
        strongBoxBacked: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyPair

    fun getKey(keyStoreAlias: String): KeyPair

    fun isKeyExist(keyStoreAlias: String): Boolean

    fun deleteKey(keyStoreAlias: String)

    fun generateSharedSecret(
        privateKey: PrivateKey,
        publicKey: PublicKey,
    ): ByteArray

    fun deriveAESKey(
        sharedSecretBytes: ByteArray,
        saltBytes: ByteArray,
        infoBytes: ByteArray,
    ): SecretKey
}
