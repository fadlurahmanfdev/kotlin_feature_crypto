package com.fadlurahmanfdev.crypto_vault.api.ed25519

import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import java.security.GeneralSecurityException

/** Ed25519 with keys held by the caller: a 32-byte seed and a 32-byte public key (RFC 8032). */
class CryptoVaultED25519 private constructor() {
    companion object {
        fun create(): CryptoVaultED25519 = CryptoVaultED25519()
    }

    fun generateKey(): CryptoVaultKeyPair =
        vaultCall("generate an Ed25519 key pair") {
            val keyPair = Ed25519Sign.KeyPair.newKeyPair()
            CryptoVaultKeyPair(keyPair.privateKey, keyPair.publicKey)
        }

    /** Returns a 64-byte signature. */
    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with Ed25519") {
            Keys.requireSize(privateKeyBytes, Curve25519.KEY_SIZE_BYTES, "Ed25519 private key")
            Ed25519Sign(privateKeyBytes).sign(data)
        }

    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an Ed25519 signature") {
            Keys.requireSize(publicKeyBytes, Curve25519.KEY_SIZE_BYTES, "Ed25519 public key")
            val verifier = Ed25519Verify(publicKeyBytes)
            try {
                verifier.verify(signatureBytes, data)
                true
            } catch (expectedInvalidSignature: GeneralSecurityException) {
                false
            }
        }
}
