package com.fadlurahmanfdev.crypto_vault.internal

import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.Signature
import java.security.SignatureException
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/**
 * RSA-PSS (RFC 8017) with SHA-256, MGF1 with SHA-256 and a 32-byte salt, over this message, where every field
 * has a 4-byte length in front: `label | context | data`. The signature has the size of the modulus. Software
 * and Keystore keys share this code.
 */
internal object RsaPssOps {
    private const val LABEL = "crypto_vault/rsa-pss/v1"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.UTF_8)
    private const val SALT_BYTES = 32
    private const val TRAILER_FIELD = 1

    fun sign(
        privateKey: PrivateKey,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray {
        SignedMessage.requireInput(contextBytes, data)
        val signature = newSignature()
        signature.initSign(privateKey)
        SignedMessage.update(signature, LABEL_BYTES, contextBytes, data)
        return signature.sign()
    }

    /**
     * A bad public key throws `INVALID_KEY`. Everything about the signature itself, such as a wrong length,
     * another key, another context or a changed byte, is `false`.
     */
    fun verify(
        publicKey: RSAPublicKey,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        SignedMessage.requireInput(contextBytes, data)
        if (signatureBytes.size != RsaKeys.modulusBytes(publicKey)) return false
        val signature = newSignature()
        signature.initVerify(publicKey)
        SignedMessage.update(signature, LABEL_BYTES, contextBytes, data)
        return try {
            signature.verify(signatureBytes)
        } catch (expectedInvalidSignature: SignatureException) {
            false
        }
    }

    /**
     * Android names the scheme `SHA256withRSA/PSS`, and Keystore keys only work with that name. A plain JVM
     * (the unit tests, and a server) names it `RSASSA-PSS` and needs the parameters.
     */
    private fun newSignature(): Signature =
        try {
            Signature.getInstance("SHA256withRSA/PSS")
        } catch (expectedOnJvm: NoSuchAlgorithmException) {
            Signature.getInstance("RSASSA-PSS").apply {
                setParameter(PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, SALT_BYTES, TRAILER_FIELD))
            }
        }
}
