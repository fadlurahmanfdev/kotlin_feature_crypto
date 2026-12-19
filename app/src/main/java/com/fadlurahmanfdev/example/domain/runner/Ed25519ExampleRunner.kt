package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.contract.ExampleContract
import com.fadlurahmanfdev.example.data.ResultLine

class Ed25519ExampleRunner(
    private val cryptoVaultED25519: CryptoVaultED25519 = CryptoVaultED25519.create(),
    private val ed25519KeyStore: CryptoVaultED25519AndroidKeyStore =
        CryptoVaultED25519AndroidKeyStore.create(),
) {
    private val message = "Transfer 10 to account 42"
    private fun signedMessage(
        content: ByteArray,
        label: String = "com.fadlurahmanfdev.example/ed25519/v1/transfer",
    ) = ExampleContract.signedMessage(label, keyId = "key-1", identifier = "account-42", content = content)

    fun runSignAndVerify(): ExampleResult = scenario("ED25519 sign and verify") {
        val data = message.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, signedMessage(data))
        listOf(
            ResultLine("message", message),
            ResultLine("signed bytes (label, key ID, identifier, content)", signedMessage(data).base64()),
            ResultLine("private key (32-byte seed)", key.privateKeyBytes.base64()),
            ResultLine("public key (32 bytes)", key.publicKeyBytes.base64()),
            ResultLine("signature (64 bytes)", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultED25519.verify(key.publicKeyBytes, signedMessage(data), signature).toString(),
            ),
        )
    }

    fun runTamperChecks(): ExampleResult = scenario("ED25519 other label and changed data") {
        val data = message.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, signedMessage(data))
        val otherLabel = "com.fadlurahmanfdev.example/ed25519/v1/login"
        val changedData = "Transfer 99 to account 42".toByteArray()
        listOf(
            ResultLine("message", message),
            ResultLine(
                "same label and data",
                cryptoVaultED25519.verify(key.publicKeyBytes, signedMessage(data), signature).toString(),
            ),
            ResultLine(
                "other label",
                cryptoVaultED25519.verify(key.publicKeyBytes, signedMessage(data, otherLabel), signature).toString(),
            ),
            ResultLine(
                "changed data",
                cryptoVaultED25519.verify(key.publicKeyBytes, signedMessage(changedData), signature).toString(),
            ),
            ResultLine(
                "changed signature",
                cryptoVaultED25519.verify(
                    key.publicKeyBytes,
                    signedMessage(data),
                    signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() },
                ).toString(),
            ),
        )
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreSignAndVerify(): ExampleResult = scenario("ED25519 Keystore sign and verify") {
        val alias = "ed25519_example"
        val data = message.toByteArray()
        if (ed25519KeyStore.isKeyExist(alias)) ed25519KeyStore.deleteKey(alias)
        val publicKey = ed25519KeyStore.generateKey(alias)
        val signature = ed25519KeyStore.sign(alias, signedMessage(data))
        listOf(
            ResultLine("message", message),
            ResultLine("alias", alias),
            ResultLine("protection level", ed25519KeyStore.getKeyInfo(alias).protectionLevel.name),
            ResultLine("public key (32 bytes)", publicKey.base64()),
            ResultLine("signature (64 bytes)", signature.base64()),
            ResultLine(
                "verified by Keystore key",
                ed25519KeyStore.verify(alias, signedMessage(data), signature).toString(),
            ),
            ResultLine(
                "verified by software vault",
                cryptoVaultED25519.verify(publicKey, signedMessage(data), signature).toString(),
            ),
        )
    }
}
