package com.fadlurahmanfdev.crypto_vault.internal.ecdh

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.shared.Keys
import com.fadlurahmanfdev.crypto_vault.internal.shared.KeystoreKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyOptions
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPair
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/** X25519 key agreement keys in Android Keystore (API 33 and above). */
internal object X25519KeyStore {
    /** Creates a key agreement key and returns its 32-byte public key. Never replaces a key. */
    fun generate(
        alias: String,
        options: X25519KeyOptions,
    ): ByteArray {
        AndroidKeyStore.requireAlias(alias)
        Curve25519.requireKeystoreSupport(options.protection)
        return AndroidKeyStore.createNew(alias) {
            AndroidKeyStore.requireChallenge(options.attestationChallenge)
            val spec =
                AndroidKeyStore.spec(alias, KeyProperties.PURPOSE_AGREE_KEY, options.protection) {
                    setAlgorithmParameterSpec(ECGenParameterSpec("x25519"))
                    options.attestationChallenge?.let { setAttestationChallenge(it) }
                }
            val generated =
                try {
                    AndroidKeyStore.generateKeyPair(KeyProperties.KEY_ALGORITHM_EC, spec)
                } catch (e: InvalidAlgorithmParameterException) {
                    // Keystore also uses it for "no biometric enrolled", which is not about the algorithm.
                    if (e.cause is IllegalStateException) throw e
                    throw CryptoVaultException(
                        CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                        "This device cannot make X25519 keys in Android Keystore",
                        e,
                    )
                }
            Curve25519.rawPublicKey(generated.public.encoded)
        }
    }

    /** The key pair under [alias]. A key of another type, such as an EC key, is `KEY_TYPE_MISMATCH`. */
    fun keyPair(alias: String): KeyPair {
        Curve25519.requireKeystoreSupport()
        return AndroidKeyStore.keyPair(alias, "X25519") { encoded, _ -> Curve25519.isX25519(encoded) }
    }

    fun publicKey(alias: String): ByteArray = Curve25519.rawPublicKey(keyPair(alias).public.encoded)

    fun info(alias: String): X25519KeyInfo = X25519KeyInfo(KeystoreKeyInfo.level(keyPair(alias).private))

    fun deriveKey(
        alias: String,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray,
        infoBytes: ByteArray,
    ): ByteArray {
        val pair = keyPair(alias)
        val peer = Keys.publicKey("XDH", Curve25519.x25519Encoded(peerPublicKeyBytes))
        // Keystore refuses a small-order key with a generic error, so it is checked before Keystore sees it.
        if (Curve25519.isUnsafeX25519Point(peerPublicKeyBytes)) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "The peer public key is not safe to use")
        }
        return Ecdh.deriveKey(saltBytes, infoBytes) {
            val agreement = KeyAgreement.getInstance("XDH", AndroidKeyStore.PROVIDER)
            agreement.init(pair.private)
            agreement.doPhase(peer, true)
            agreement.generateSecret()
        }
    }
}
