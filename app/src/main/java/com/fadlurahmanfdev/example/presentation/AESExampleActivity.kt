package com.fadlurahmanfdev.example.presentation

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.AesBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.AesExampleRunner
import com.fadlurahmanfdev.example.domain.runner.DemoLog
import com.fadlurahmanfdev.example.domain.runner.base64

class AESExampleActivity : AlgorithmExampleActivity() {

    private val runner = AesExampleRunner()
    private val bestPractice = AesBestPracticeRunner()

    override val toolbarTitle: String = "AES Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Flow: Android Keystore AES-GCM",
            desc = "Key stored in Android Keystore, nonce made for you, context bound with aad",
            enum = "KEYSTORE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Software AES-GCM",
            desc = "Key held in memory, nonce made for you, context bound with aad",
            enum = "SOFTWARE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Payload layout",
            desc = "Version, nonce, cipher text and tag of one payload",
            enum = "PAYLOAD_LAYOUT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Failures look the same",
            desc = "Wrong aad, wrong key, changed byte and short payload give one error",
            enum = "FAILURES",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: one message",
            desc = "Version, key ID and aad (flow, key, record) around the raw call. Wrong record, flow, key or byte are all rejected.",
            enum = "AES_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: big data in chunks",
            desc = "Chunk index and final flag in the aad. A dropped, reordered or repeated chunk is rejected.",
            enum = "AES_BEST_PRACTICE_CHUNKS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: biometric encrypt",
            desc = "A strong biometric for every use: initEncrypt, BiometricPrompt, finish.",
            enum = "AES_BIOMETRIC_ENCRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: biometric decrypt",
            desc = "Decrypts what biometric encrypt made: initDecrypt, BiometricPrompt, finish.",
            enum = "AES_BIOMETRIC_DECRYPT",
        ),
    )

    /** Kept in memory only, so decrypt works after encrypt. */
    private var payload: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "KEYSTORE_GCM" -> runner.runKeystore()
            "SOFTWARE_GCM" -> runner.runSoftware()
            "PAYLOAD_LAYOUT" -> runner.runPayloadLayout()
            "FAILURES" -> runner.runFailures()
            "AES_BEST_PRACTICE" -> bestPractice.runMessage()
            "AES_BEST_PRACTICE_CHUNKS" -> bestPractice.runChunks()
            "AES_BIOMETRIC_ENCRYPT" -> return encryptWithBiometric()
            "AES_BIOMETRIC_DECRYPT" -> return decryptWithBiometric()
            else -> return
        }
        showResult(result)
    }

    private fun encryptWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            showResult(ExampleResult("Biometric AES-GCM encrypt", log.lines))
            return
        }
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        payload = null
        try {
            vault.deleteKey(ALIAS)
            vault.generateKey(ALIAS, AESKeyOptions(protection))
            log.add("generateKey()", "new key for every use")
            val operation = vault.initEncrypt(ALIAS, DATA)
            log.add("initEncrypt()", "waiting for biometric")

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val output = operation.finish()
                        payload = output
                        log.add("finish(), payload (base64)", output.base64())
                    } catch (e: CryptoVaultException) {
                        log.add("error code", e.code.name)
                    }
                    showResult(ExampleResult("Biometric AES-GCM encrypt", log.lines))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    showResult(ExampleResult("Biometric AES-GCM encrypt", log.lines))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric AES-GCM encrypt")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
            showResult(ExampleResult("Biometric AES-GCM encrypt", log.lines))
        }
    }

    private fun decryptWithBiometric() {
        val log = DemoLog()
        val input = payload
        if (input == null) {
            log.add("nothing to decrypt", "Run \"biometric encrypt\" first.")
            showResult(ExampleResult("Biometric AES-GCM decrypt", log.lines))
            return
        }
        val vault = CryptoVaultAESAndroidKeyStore.create()
        try {
            val operation = vault.initDecrypt(ALIAS, input)
            log.add("initDecrypt()", "waiting for biometric")

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val plainText = operation.finish()
                        log.add("finish(), decrypted", String(plainText))
                    } catch (e: CryptoVaultException) {
                        log.add("error code", e.code.name)
                    }
                    showResult(ExampleResult("Biometric AES-GCM decrypt", log.lines))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    showResult(ExampleResult("Biometric AES-GCM decrypt", log.lines))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric AES-GCM decrypt")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
            showResult(ExampleResult("Biometric AES-GCM decrypt", log.lines))
        }
    }

    private companion object {
        const val ALIAS = "biometric_aes"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
