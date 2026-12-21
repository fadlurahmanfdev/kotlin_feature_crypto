package com.fadlurahmanfdev.crypto_vault.internal.ecdh

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.shared.Keys
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.google.crypto.tink.subtle.X25519
import java.security.InvalidKeyException

/**
 * X25519 (RFC 7748) on raw 32-byte keys, then HKDF-SHA256 with the salt and `info` that the caller passes,
 * unchanged. Tink does the curve work. [Ecdh] rejects the all-zero secret that a small-order peer key gives.
 */
internal object X25519Ops {
    fun generateKey(): CryptoVaultKeyPair {
        val privateKey = X25519.generatePrivateKey()
        return CryptoVaultKeyPair(privateKey, X25519.publicFromPrivate(privateKey))
    }

    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray {
        Keys.requireSize(privateKeyBytes, Curve25519.KEY_SIZE_BYTES, "X25519 private key")
        return X25519.publicFromPrivate(privateKeyBytes)
    }

    fun deriveKey(
        privateKeyBytes: ByteArray,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray,
        infoBytes: ByteArray,
    ): ByteArray {
        Keys.requireSize(privateKeyBytes, Curve25519.KEY_SIZE_BYTES, "X25519 private key")
        Keys.requireSize(peerPublicKeyBytes, Curve25519.KEY_SIZE_BYTES, "X25519 public key")
        return Ecdh.deriveKey(saltBytes, infoBytes) {
            try {
                X25519.computeSharedSecret(privateKeyBytes, peerPublicKeyBytes)
            } catch (e: InvalidKeyException) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INVALID_KEY,
                    "The peer public key is not safe to use",
                    e,
                )
            }
        }
    }
}
