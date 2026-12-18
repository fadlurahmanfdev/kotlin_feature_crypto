package com.fadlurahmanfdev.crypto_vault.api.x25519

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.Ecdh
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.google.crypto.tink.subtle.X25519
import java.security.InvalidKeyException

/**
 * X25519 key agreement with keys held by the caller: a 32-byte private key and a 32-byte public key
 * (RFC 7748). Works on every supported Android version. Prefer [CryptoVaultX25519AndroidKeyStore]
 * for long-lived keys on API 33 and above.
 *
 * X25519 does not prove who a public key belongs to. Get the peer's key from a source you trust, or
 * verify a signature on it.
 */
class CryptoVaultX25519 private constructor() {
    companion object {
        fun create(): CryptoVaultX25519 = CryptoVaultX25519()
    }

    fun generateKey(): CryptoVaultKeyPair =
        vaultCall("generate an X25519 key pair") {
            val privateKey = X25519.generatePrivateKey()
            CryptoVaultKeyPair(privateKey, X25519.publicFromPrivate(privateKey))
        }

    /**
     * X25519 with the peer's public key, then HKDF-SHA256. Returns a 32-byte AES key.
     *
     * @param infoBytes required and not empty. HKDF context that your app chooses to say what the key is
     *   for, such as `"com.example.chat/v1/session-key"`. It is not secret, but both sides must pass the
     *   same bytes. Adding both public keys to it ties the key to those two parties.
     * @param saltBytes optional. Both sides must pass the same bytes.
     */
    fun deriveAESKey(
        privateKeyBytes: ByteArray,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray,
    ): ByteArray =
        vaultCall("derive a key with X25519") {
            Keys.requireSize(privateKeyBytes, Curve25519.KEY_SIZE_BYTES, "X25519 private key")
            Keys.requireSize(peerPublicKeyBytes, Curve25519.KEY_SIZE_BYTES, "X25519 public key")
            Ecdh.deriveKey(saltBytes, infoBytes) {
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
