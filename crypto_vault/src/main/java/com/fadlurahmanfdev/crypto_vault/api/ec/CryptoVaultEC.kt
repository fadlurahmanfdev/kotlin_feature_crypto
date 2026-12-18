package com.fadlurahmanfdev.crypto_vault.api.ec

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AesCipher
import com.fadlurahmanfdev.crypto_vault.internal.Ecdh
import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.signBytes
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.internal.verifyBytes
import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.EncryptedData
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement
import javax.crypto.spec.SecretKeySpec

/**
 * EC P-256 with keys held by the caller. Public keys are X.509 DER, private keys PKCS#8 DER,
 * signatures DER-encoded ECDSA with SHA-256.
 */
class CryptoVaultEC private constructor() {
    companion object {
        private const val ALGORITHM = "EC"
        private const val LENGTH_BYTES = 4
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16

        /** Part of the ECIES format: changing it makes old payloads impossible to decrypt. */
        private const val ECIES_HKDF_INFO = "CryptoVaultEC-AES-256-GCM"

        fun create(): CryptoVaultEC = CryptoVaultEC()
    }

    fun generateKey(): CryptoVaultKeyPair =
        vaultCall("generate an EC key pair") {
            val keyPair = newKeyPair()
            CryptoVaultKeyPair(keyPair.private.encoded, keyPair.public.encoded)
        }

    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with EC") {
            signature().signBytes(Keys.privateKey(ALGORITHM, privateKeyBytes), data)
        }

    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an EC signature") {
            signature().verifyBytes(Keys.publicKey(ALGORITHM, publicKeyBytes), data, signatureBytes)
        }

    /**
     * ECDH with the peer's public key, then HKDF-SHA256. Returns a 32-byte AES key.
     *
     * @param infoBytes required and not empty. HKDF context that your app chooses to say what the key is
     *   for, such as `"com.example.chat/v1/session-key"`. It is not secret, but both sides must pass the
     *   same bytes. Use a different value for each purpose.
     * @param saltBytes optional. Both sides must pass the same bytes.
     */
    fun deriveAESKey(
        privateKeyBytes: ByteArray,
        peerPublicKeyBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray,
    ): ByteArray =
        vaultCall("derive a key with ECDH") {
            Ecdh.deriveKey(
                KeyAgreement.getInstance("ECDH"),
                Keys.privateKey(ALGORITHM, privateKeyBytes),
                Keys.publicKey(ALGORITHM, peerPublicKeyBytes),
                saltBytes,
                infoBytes,
            )
        }

    /**
     * Encrypts to a public key: ephemeral ECDH, HKDF-SHA256, AES-256-GCM.
     *
     * Returns `[4-byte big-endian length][ephemeral public key][12-byte IV][ciphertext and tag]`.
     */
    fun encrypt(
        recipientPublicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): ByteArray =
        vaultCall("encrypt with ECIES") {
            val ephemeral = newKeyPair()
            val encrypted =
                withDerivedKey(ephemeral.private.encoded, recipientPublicKeyBytes) { key ->
                    AesCipher.encrypt(key, plainTextBytes, AESMode.GCM)
                }
            envelope(ephemeral.public.encoded, encrypted)
        }

    fun decrypt(
        recipientPrivateKeyBytes: ByteArray,
        encryptedBytes: ByteArray,
    ): ByteArray =
        vaultCall("decrypt with ECIES") {
            val buffer = ByteBuffer.wrap(encryptedBytes)
            val publicKeyLength = if (buffer.remaining() >= LENGTH_BYTES) buffer.int else -1
            if (publicKeyLength <= 0 || publicKeyLength > buffer.remaining() - IV_BYTES - TAG_BYTES) {
                throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "Not an ECIES payload")
            }
            val ephemeralPublicKey = ByteArray(publicKeyLength).also { buffer.get(it) }
            val iv = ByteArray(IV_BYTES).also { buffer.get(it) }
            val cipherText = ByteArray(buffer.remaining()).also { buffer.get(it) }
            withDerivedKey(recipientPrivateKeyBytes, ephemeralPublicKey) { key ->
                AesCipher.decrypt(key, cipherText, iv, AESMode.GCM)
            }
        }

    private fun <T> withDerivedKey(
        privateKeyBytes: ByteArray,
        publicKeyBytes: ByteArray,
        block: (SecretKeySpec) -> T,
    ): T {
        val keyBytes = deriveAESKey(privateKeyBytes, publicKeyBytes, infoBytes = ECIES_HKDF_INFO.toByteArray())
        return try {
            block(SecretKeySpec(keyBytes, "AES"))
        } finally {
            keyBytes.fill(0)
        }
    }

    private fun envelope(
        ephemeralPublicKey: ByteArray,
        encrypted: EncryptedData,
    ): ByteArray =
        ByteBuffer.allocate(
            LENGTH_BYTES + ephemeralPublicKey.size + encrypted.ivBytes.size + encrypted.encryptedBytes.size,
        )
            .putInt(ephemeralPublicKey.size)
            .put(ephemeralPublicKey)
            .put(encrypted.ivBytes)
            .put(encrypted.encryptedBytes)
            .array()

    private fun newKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance(ALGORITHM)
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return generator.generateKeyPair()
    }

    private fun signature() = Signature.getInstance("SHA256withECDSA")
}
