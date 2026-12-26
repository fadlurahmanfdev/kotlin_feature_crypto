package com.fadlurahmanfdev.crypto_vault.internal.ecdsa

import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.fadlurahmanfdev.crypto_vault.internal.shared.SignInput
import com.fadlurahmanfdev.crypto_vault.internal.shared.signData
import com.fadlurahmanfdev.crypto_vault.internal.shared.verifyBytes
import java.security.PrivateKey
import java.security.Signature

/**
 * ECDSA P-256 with SHA-256 over exactly the bytes the caller passes. The signature is raw `r | s`, 64 bytes.
 * Software and Keystore keys share this code.
 */
internal object EcdsaOps {
    fun sign(
        privateKey: PrivateKey,
        data: ByteArray,
    ): ByteArray {
        SignInput.requireSize(data)
        return sign(signer(privateKey), data)
    }

    fun signer(privateKey: PrivateKey): Signature =
        Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey) }

    /** Finishes a signature from [signer]. */
    fun sign(
        signature: Signature,
        data: ByteArray,
    ): ByteArray = EcdsaSignatureFormat.toRaw(signature.signData(data))

    /**
     * A bad public key throws `INVALID_KEY`. Everything about the signature itself, such as a wrong length, a
     * value out of range, another key or a changed byte, is `false`.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        SignInput.requireSize(data)
        val publicKey = P256.decodePublicKey(publicKeyBytes)
        val der = EcdsaSignatureFormat.toDer(signatureBytes) ?: return false
        return Signature.getInstance("SHA256withECDSA").verifyBytes(publicKey.key, data, der)
    }
}
