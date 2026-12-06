package com.fadlurahmanfdev.example.domain.runner

import android.util.Base64
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class Ed25519ExampleRunner(
    private val cryptoVaultED25519: CryptoVaultED25519 = CryptoVaultED25519.create(),
    private val ed25519KeyStore: CryptoVaultED25519AndroidKeyStore =
        CryptoVaultED25519AndroidKeyStore.create(),
    private val x25519KeyStore: CryptoVaultX25519AndroidKeyStore =
        CryptoVaultX25519AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
) {
    fun runSignAndVerify(): ExampleResult {
        val plainText = "Passw0rd!Sus4hB9t"
        val plainTextBytes = plainText.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signatureBytes = cryptoVaultED25519.generateSignature(
            privateKeyBytes = key.privateKeyBytes,
            plainTextBytes = plainTextBytes,
        )
        val isVerified = cryptoVaultED25519.verifySignature(
            publicKeyBytes = key.publicKeyBytes,
            plainTextBytes = plainTextBytes,
            signatureBytes = signatureBytes,
        )
        val encodedPrivateKey = Base64.encodeToString(key.privateKeyBytes, Base64.NO_WRAP)
        val encodedPublicKey = Base64.encodeToString(key.publicKeyBytes, Base64.NO_WRAP)
        val encodedSignature = Base64.encodeToString(signatureBytes, Base64.NO_WRAP)
        return ExampleResult(
            scenarioTitle = "ED25519 sign and verify",
            lines = listOf(
                ResultLine("plain text", plainText),
                ResultLine("private key", encodedPrivateKey),
                ResultLine("public key", encodedPublicKey),
                ResultLine("signature", encodedSignature),
                ResultLine("signature verified", isVerified.toString()),
            ),
        )
    }

    fun runKeyStoreSignAndVerify(): ExampleResult {
        val alias = "ed25519_example"
        return try {
            if (ed25519KeyStore.isKeyExist(alias)) {
                ed25519KeyStore.deleteKey(alias)
            }
            val plainText = "Passw0rd!Sus4hB9t"
            val plainTextBytes = plainText.toByteArray()
            val key = ed25519KeyStore.generateKey(keyStoreAlias = alias)
            val loaded = ed25519KeyStore.getKey(alias)
            val signatureBytes = ed25519KeyStore.sign(
                privateKey = key.private,
                plainTextBytes = plainTextBytes,
            )
            val isVerified = ed25519KeyStore.verify(
                publicKey = loaded.public,
                plainTextBytes = plainTextBytes,
                signatureBytes = signatureBytes,
            )
            ExampleResult(
                scenarioTitle = "ED25519 Keystore sign and verify",
                lines = listOf(
                    ResultLine("plain text", plainText),
                    ResultLine("alias", alias),
                    ResultLine(
                        "public key",
                        Base64.encodeToString(key.public.encoded, Base64.NO_WRAP),
                    ),
                    ResultLine("signature", Base64.encodeToString(signatureBytes, Base64.NO_WRAP)),
                    ResultLine("signature verified", isVerified.toString()),
                ),
            )
        } catch (e: CryptoVaultException) {
            errorResult(scenarioTitle = "ED25519 Keystore sign and verify", error = e)
        }
    }

    fun runX25519KeyAgreement(): ExampleResult {
        val aliceAlias = "x25519_example_alice"
        val bobAlias = "x25519_example_bob"
        return try {
            if (x25519KeyStore.isKeyExist(aliceAlias)) x25519KeyStore.deleteKey(aliceAlias)
            if (x25519KeyStore.isKeyExist(bobAlias)) x25519KeyStore.deleteKey(bobAlias)

            val plainText = "Passw0rd!Sus4hB9t"
            val aliceKey = x25519KeyStore.generateKey(keyStoreAlias = aliceAlias)
            val bobKey = x25519KeyStore.generateKey(keyStoreAlias = bobAlias)
            val aliceSecret = x25519KeyStore.generateSharedSecret(
                privateKey = aliceKey.private,
                publicKey = bobKey.public,
            )
            val bobSecret = x25519KeyStore.generateSharedSecret(
                privateKey = bobKey.private,
                publicKey = aliceKey.public,
            )
            val aliceAes = x25519KeyStore.deriveAESKey(sharedSecretBytes = aliceSecret)
            val bobAes = x25519KeyStore.deriveAESKey(sharedSecretBytes = bobSecret)
            val encrypted = cryptoVaultAES.encrypt(secretKey = aliceAes, plainText = plainText)
            val decrypted = cryptoVaultAES.decrypt(
                secretKey = bobAes,
                encryptedBytes = encrypted.encryptedBytes,
                ivBytes = encrypted.ivBytes,
            )
            ExampleResult(
                scenarioTitle = "X25519 Keystore agreement",
                lines = listOf(
                    ResultLine("plain text", plainText),
                    ResultLine(
                        "alice public key",
                        Base64.encodeToString(aliceKey.public.encoded, Base64.NO_WRAP),
                    ),
                    ResultLine(
                        "bob public key",
                        Base64.encodeToString(bobKey.public.encoded, Base64.NO_WRAP),
                    ),
                    ResultLine("secrets match", aliceSecret.contentEquals(bobSecret).toString()),
                    ResultLine(
                        "derived keys match",
                        aliceAes.encoded.contentEquals(bobAes.encoded).toString(),
                    ),
                    ResultLine("decrypted", String(decrypted)),
                ),
            )
        } catch (e: CryptoVaultException) {
            errorResult(scenarioTitle = "X25519 Keystore agreement", error = e)
        }
    }

    private fun errorResult(scenarioTitle: String, error: CryptoVaultException): ExampleResult {
        return ExampleResult(
            scenarioTitle = scenarioTitle,
            lines = listOf(
                ResultLine("error code", error.code),
                ResultLine("message", error.message ?: ""),
            ),
        )
    }
}
