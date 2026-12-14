package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class Ed25519ExampleRunner(
    private val cryptoVaultED25519: CryptoVaultED25519 = CryptoVaultED25519.create(),
    private val ed25519KeyStore: CryptoVaultED25519AndroidKeyStore =
        CryptoVaultED25519AndroidKeyStore.create(),
) {
    private val plainText = "Passw0rd!Sus4hB9t"

    fun runSignAndVerify(): ExampleResult = scenario("ED25519 sign and verify") {
        val data = plainText.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultED25519.verify(key.publicKeyBytes, data, signature).toString(),
            ),
        )
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreSignAndVerify(): ExampleResult = scenario("ED25519 Keystore sign and verify") {
        val alias = "ed25519_example"
        val data = plainText.toByteArray()
        val publicKey = ed25519KeyStore.generateKey(alias)
        val signature = ed25519KeyStore.sign(alias, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("alias", alias),
            ResultLine("public key", publicKey.base64()),
            ResultLine("signature", signature.base64()),
            ResultLine("signature verified", ed25519KeyStore.verify(alias, data, signature).toString()),
        )
    }
}
