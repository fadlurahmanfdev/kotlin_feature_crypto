package com.fadlurahmanfdev.crypto_vault.internal.ecdh

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256PublicKey
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement

/**
 * ECDH on P-256, then HKDF-SHA256 with the salt and `info` that the caller passes, unchanged. What `info`
 * holds is the caller's contract. Software and Keystore keys share this code.
 */
internal object EcdhOps {
    /** [agreement] must be a new `ECDH` [KeyAgreement], from the provider that holds [privateKey]. */
    fun deriveKey(
        agreement: KeyAgreement,
        privateKey: PrivateKey,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray,
        infoBytes: ByteArray,
    ): ByteArray {
        val peer = P256.decodePublicKey(peerPublicKeyBytes)
        return Ecdh.deriveKey(saltBytes, infoBytes) {
            agreement.init(privateKey)
            agreement.doPhase(peer.key, true)
            sharedSecret(agreement)
        }
    }

    /**
     * Checks that [publicKey] belongs to [privateKey]. The shared secret of a private key with the base point
     * is the x-coordinate of its public key. A pair that does not match would give a different key on each side.
     */
    fun requireMatchingPair(
        privateKey: PrivateKey,
        publicKey: P256PublicKey,
    ) {
        val x = publicKeyX(privateKey)
        try {
            val expected = publicKey.point.copyOfRange(1, 1 + P256.COORDINATE_BYTES)
            if (!MessageDigest.isEqual(x, expected)) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INVALID_KEY,
                    "The public key does not belong to the private key",
                )
            }
        } finally {
            x.fill(0)
        }
    }

    /** The x-coordinate of the public key of [privateKey]: its agreement with the base point. */
    fun publicKeyX(privateKey: PrivateKey): ByteArray {
        val basePoint = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(P256.params.generator, P256.params))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(basePoint, true)
        return sharedSecret(agreement)
    }

    /** The x-coordinate, always 32 bytes. Some providers drop leading zero bytes. */
    private fun sharedSecret(agreement: KeyAgreement): ByteArray {
        val secret = agreement.generateSecret()
        try {
            return P256.fixedWidth(secret)
        } finally {
            secret.fill(0)
        }
    }
}
