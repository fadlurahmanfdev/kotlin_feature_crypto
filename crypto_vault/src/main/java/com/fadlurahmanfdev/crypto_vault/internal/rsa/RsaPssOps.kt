package com.fadlurahmanfdev.crypto_vault.internal.rsa

import com.fadlurahmanfdev.crypto_vault.internal.shared.SignInput
import com.fadlurahmanfdev.crypto_vault.internal.shared.signData
import com.fadlurahmanfdev.crypto_vault.internal.shared.verifyBytes
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/**
 * RSA-PSS (RFC 8017) with SHA-256, MGF1 with SHA-256 and a 32-byte salt, over exactly the bytes the caller
 * passes. The signature has the size of the modulus. Software and Keystore keys share this code.
 */
internal object RsaPssOps {
    private const val SALT_BYTES = 32
    private const val TRAILER_FIELD = 1

    fun sign(
        privateKey: PrivateKey,
        data: ByteArray,
    ): ByteArray {
        SignInput.requireSize(data)
        return signer(privateKey).signData(data)
    }

    fun signer(privateKey: PrivateKey): Signature = newSignature().apply { initSign(privateKey) }

    /**
     * A bad public key throws `INVALID_KEY`. Everything about the signature itself, such as a wrong length,
     * another key or a changed byte, is `false`.
     */
    fun verify(
        publicKey: RSAPublicKey,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean {
        SignInput.requireSize(data)
        if (signatureBytes.size != RsaKeys.modulusBytes(publicKey)) return false
        return newSignature().verifyBytes(publicKey, data, signatureBytes)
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
