package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECDHRole
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement

/** What the caller says about one key agreement. */
internal class EcdhRequest(
    val peerPublicKeyBytes: ByteArray,
    val role: ECDHRole,
    val contextBytes: ByteArray,
    val saltBytes: ByteArray,
)

/**
 * ECDH on P-256, then HKDF-SHA256. The HKDF info has a 4-byte length in front of each field:
 * `label | initiator public key | responder public key | context`, with the public keys as 65-byte SEC 1
 * points. Software and Keystore keys share this code.
 */
internal object EcdhOps {
    private const val LABEL = "crypto_vault/ecdh-p256/v1"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.UTF_8)

    /**
     * [agreement] must be a new `ECDH` [KeyAgreement], from the provider that holds [privateKey].
     * [ownPublicKey] is the public key of [privateKey].
     */
    fun deriveKey(
        agreement: KeyAgreement,
        privateKey: PrivateKey,
        ownPublicKey: P256PublicKey,
        request: EcdhRequest,
    ): ByteArray {
        if (request.contextBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "contextBytes must not be empty")
        }
        val peer = P256.decodePublicKey(request.peerPublicKeyBytes)
        val info =
            when (request.role) {
                ECDHRole.INITIATOR ->
                    LengthPrefixed.build(
                        LABEL_BYTES,
                        ownPublicKey.point,
                        peer.point,
                        request.contextBytes,
                    )
                ECDHRole.RESPONDER ->
                    LengthPrefixed.build(
                        LABEL_BYTES,
                        peer.point,
                        ownPublicKey.point,
                        request.contextBytes,
                    )
            }
        try {
            return Ecdh.deriveKey(request.saltBytes, info) {
                agreement.init(privateKey)
                agreement.doPhase(peer.key, true)
                sharedSecret(agreement)
            }
        } finally {
            info.fill(0)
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
        val basePoint = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(P256.params.generator, P256.params))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(basePoint, true)
        val x = sharedSecret(agreement)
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
