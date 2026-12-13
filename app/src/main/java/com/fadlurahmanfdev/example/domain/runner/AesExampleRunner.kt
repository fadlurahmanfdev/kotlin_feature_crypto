package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class AesExampleRunner(
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val cryptoVaultAESAndroidKeyStore: CryptoVaultAESAndroidKeyStore =
        CryptoVaultAESAndroidKeyStore.create(),
) {
    private val plainText = "Passw0rd!"

    fun runKeystore(mode: AESMode): ExampleResult = scenario("AES via Android Keystore, $mode") {
        val alias = "example_aes_${mode.name.lowercase()}"
        cryptoVaultAESAndroidKeyStore.generateKey(alias, AESKeyOptions(mode = mode))
        val encrypted = cryptoVaultAESAndroidKeyStore.encrypt(alias, plainText.toByteArray(), mode)
        val decrypted = String(
            cryptoVaultAESAndroidKeyStore.decrypt(alias, encrypted.encryptedBytes, encrypted.ivBytes, mode),
        )
        listOf(
            ResultLine("keystore alias", alias),
            ResultLine("plain text", plainText),
            ResultLine("encrypted text", encrypted.encryptedBytes.base64()),
            ResultLine("generated IV", encrypted.ivBytes.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }

    fun runSoftware(mode: AESMode): ExampleResult = scenario("Software AES, $mode") {
        val key = cryptoVaultAES.generateKey()
        val encrypted = cryptoVaultAES.encrypt(key, plainText.toByteArray(), mode)
        val decrypted = String(
            cryptoVaultAES.decrypt(key, encrypted.encryptedBytes, encrypted.ivBytes, mode),
        )
        listOf(
            ResultLine("secret key", key.base64()),
            ResultLine("plain text", plainText),
            ResultLine("encrypted text", encrypted.encryptedBytes.base64()),
            ResultLine("generated IV", encrypted.ivBytes.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }
}
