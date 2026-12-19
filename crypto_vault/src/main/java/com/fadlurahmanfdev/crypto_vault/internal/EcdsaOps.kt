package com.fadlurahmanfdev.crypto_vault.internal

import java.security.PrivateKey
import java.security.Signature
import java.security.SignatureException

/**
 * ECDSA P-256 with SHA-256 over this message, where every field has a 4-byte length in front:
 * `label | context | data`. The signature is raw `r | s`, 64 bytes. Software and Keystore keys share this code.
 */
internal object EcdsaOps {
    private const val LABEL = "crypto_vault/ecdsa-p256/v1"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.UTF_8)

    fun sign(
        privateKey: PrivateKey,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray {
        SignedMessage.requireInput(contextBytes, data)
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        SignedMessage.update(signature, LABEL_BYTES, contextBytes, data)
        return EcdsaSignatureFormat.toRaw(signature.sign())
    }

    /**
     * A bad public key throws `INVALID_KEY`. Everything about the signature itself, such as a wrong length, a
     * value out of range, another key, another context or a changed byte, is `false`.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        SignedMessage.requireInput(contextBytes, data)
        val publicKey = P256.decodePublicKey(publicKeyBytes)
        val der = EcdsaSignatureFormat.toDer(signatureBytes) ?: return false
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initVerify(publicKey.key)
        SignedMessage.update(signature, LABEL_BYTES, contextBytes, data)
        return try {
            signature.verify(der)
        } catch (expectedInvalidSignature: SignatureException) {
            false
        }
    }
}
