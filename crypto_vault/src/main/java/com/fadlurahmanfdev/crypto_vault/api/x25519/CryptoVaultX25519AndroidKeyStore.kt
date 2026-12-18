package com.fadlurahmanfdev.crypto_vault.api.x25519

import android.os.Build
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.Ecdh
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import java.security.KeyPair
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/**
 * X25519 key agreement with private keys that never leave Android Keystore (API 33, no StrongBox).
 * Public keys are 32 raw bytes (RFC 7748).
 *
 * Below API 33 every key operation throws `ALGORITHM_NOT_SUPPORTED`.
 */
class CryptoVaultX25519AndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        fun create(): CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore()
    }

    /** Creates a key pair under [keyStoreAlias], replacing any key already there, and returns its public key. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun generateKey(
        keyStoreAlias: String,
        protection: KeyProtection = KeyProtection(),
    ): ByteArray =
        vaultCall("generate a Keystore X25519 key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport(protection)
            val spec =
                AndroidKeyStore.spec(keyStoreAlias, KeyProperties.PURPOSE_AGREE_KEY, protection) {
                    setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                }
            val keyPair = AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
            Curve25519.rawPublicKey(keyPair.public.encoded)
        }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport()
            Curve25519.rawPublicKey(keyPair(keyStoreAlias).public.encoded)
        }

    /**
     * X25519 with the peer's 32-byte public key, then HKDF-SHA256. Returns a 32-byte AES key.
     *
     * @param infoBytes required and not empty. HKDF context that your app chooses to say what the key is
     *   for, such as `"com.example.chat/v1/session-key"`. It is not secret, but both sides must pass the
     *   same bytes. Use a different value for each purpose.
     * @param saltBytes optional. Both sides must pass the same bytes.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun deriveAESKey(
        keyStoreAlias: String,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray,
    ): ByteArray =
        vaultCall("derive a key with X25519") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            Curve25519.requireKeystoreSupport()
            Ecdh.deriveKey(
                KeyAgreement.getInstance("XDH", AndroidKeyStore.PROVIDER),
                keyPair(keyStoreAlias).private,
                Keys.publicKey("XDH", Curve25519.x25519Encoded(peerPublicKeyBytes)),
                saltBytes,
                infoBytes,
            )
        }

    private fun keyPair(alias: String): KeyPair =
        AndroidKeyStore.keyPair(alias, "X25519") { encoded, _ -> Curve25519.isX25519(encoded) }
}
