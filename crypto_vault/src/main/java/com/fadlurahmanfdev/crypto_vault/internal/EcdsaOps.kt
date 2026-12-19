package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.security.PrivateKey
import java.security.Signature
import java.security.SignatureException

/**
 * ECDSA P-256 with SHA-256 over this message, where every field has a 4-byte length in front:
 * `label | context | data`. The signature is raw `r | s`, 64 bytes. Software and Keystore keys share this code.
 */
internal object EcdsaOps {
    /** One message this big is a sign that the data should be hashed or split first. */
    const val MAX_DATA_BYTES = 16 * 1024 * 1024

    private const val LABEL = "crypto_vault/ecdsa-p256/v1"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.UTF_8)

    fun sign(
        privateKey: PrivateKey,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray {
        requireInput(contextBytes, data)
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        update(signature, contextBytes, data)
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
        requireInput(contextBytes, data)
        val publicKey = P256.decodePublicKey(publicKeyBytes)
        val der = EcdsaSignatureFormat.toDer(signatureBytes) ?: return false
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initVerify(publicKey.key)
        update(signature, contextBytes, data)
        return try {
            signature.verify(der)
        } catch (expectedInvalidSignature: SignatureException) {
            false
        }
    }

    /** Feeds the length-prefixed message to [signature] without making a second copy of the data. */
    private fun update(
        signature: Signature,
        contextBytes: ByteArray,
        data: ByteArray,
    ) {
        listOf(LABEL_BYTES, contextBytes, data).forEach {
            signature.update(LengthPrefixed.length(it.size))
            signature.update(it)
        }
    }

    private fun requireInput(
        contextBytes: ByteArray,
        data: ByteArray,
    ) {
        if (contextBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "contextBytes must not be empty")
        }
        if (data.size > MAX_DATA_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Data is ${data.size} bytes, but at most $MAX_DATA_BYTES can be signed at once. " +
                    "Sign a hash of the data instead.",
            )
        }
    }
}
