package com.fadlurahmanfdev.crypto_vault.api.rsa

import com.fadlurahmanfdev.crypto_vault.internal.Keys
import com.fadlurahmanfdev.crypto_vault.internal.RsaAlgorithms
import com.fadlurahmanfdev.crypto_vault.internal.signBytes
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.internal.verifyBytes
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.RSAEncryptionPadding
import com.fadlurahmanfdev.crypto_vault.model.RSASignaturePadding
import java.security.KeyPairGenerator

/**
 * RSA with keys held by the caller. Public keys are X.509 DER, private keys PKCS#8 DER.
 *
 * Use it with a public key received from somewhere else, whatever holds the private key.
 */
class CryptoVaultRSA private constructor() {
    companion object {
        private const val ALGORITHM = "RSA"

        fun create(): CryptoVaultRSA = CryptoVaultRSA()
    }

    fun generateKey(keySize: Int = 2048): CryptoVaultKeyPair =
        vaultCall("generate an RSA key pair") {
            RsaAlgorithms.requireKeySize(keySize)
            val generator = KeyPairGenerator.getInstance(ALGORITHM)
            generator.initialize(keySize)
            val keyPair = generator.generateKeyPair()
            CryptoVaultKeyPair(keyPair.private.encoded, keyPair.public.encoded)
        }

    fun encrypt(
        publicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        padding: RSAEncryptionPadding = RSAEncryptionPadding.OAEP_SHA256,
    ): ByteArray =
        vaultCall("encrypt with RSA") {
            RsaAlgorithms.encrypt(Keys.publicKey(ALGORITHM, publicKeyBytes), plainTextBytes, padding)
        }

    fun decrypt(
        privateKeyBytes: ByteArray,
        encryptedBytes: ByteArray,
        padding: RSAEncryptionPadding = RSAEncryptionPadding.OAEP_SHA256,
    ): ByteArray =
        vaultCall("decrypt with RSA") {
            RsaAlgorithms.decrypt(Keys.privateKey(ALGORITHM, privateKeyBytes), encryptedBytes, padding)
        }

    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
        padding: RSASignaturePadding = RSASignaturePadding.PSS,
    ): ByteArray =
        vaultCall("sign with RSA") {
            RsaAlgorithms.signature(padding).signBytes(Keys.privateKey(ALGORITHM, privateKeyBytes), data)
        }

    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
        padding: RSASignaturePadding = RSASignaturePadding.PSS,
    ): Boolean =
        vaultCall("verify an RSA signature") {
            RsaAlgorithms.signature(padding)
                .verifyBytes(Keys.publicKey(ALGORITHM, publicKeyBytes), data, signatureBytes)
        }
}
