package com.fadlurahmanfdev.crypto_vault.domain.contracts

import android.security.keystore.KeyGenParameterSpec
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey

/**
 * Internal contract for Android Keystore Ed25519 key lifecycle and signatures.
 */
interface ED25519AndroidKeyStoreOperation {
    fun generateKey(
        keyStoreAlias: String,
        strongBoxBacked: Boolean,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit,
    ): KeyPair

    fun getKey(keyStoreAlias: String): KeyPair

    fun isKeyExist(keyStoreAlias: String): Boolean

    fun deleteKey(keyStoreAlias: String)

    fun sign(
        privateKey: PrivateKey,
        plainTextBytes: ByteArray,
    ): ByteArray

    fun verify(
        publicKey: PublicKey,
        signatureBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): Boolean
}
