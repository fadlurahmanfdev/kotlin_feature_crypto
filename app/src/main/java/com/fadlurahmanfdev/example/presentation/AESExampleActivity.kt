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
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.runner.AesBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.AesExampleRunner
import com.fadlurahmanfdev.example.domain.runner.scenario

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
            title = "Best practice: biometric per use",
            desc = "A strong biometric for every use: init, BiometricPrompt.CryptoObject, finish.",
            enum = "AES_BIOMETRIC",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "KEYSTORE_GCM" -> runner.runKeystore()
            "SOFTWARE_GCM" -> runner.runSoftware()
            "PAYLOAD_LAYOUT" -> runner.runPayloadLayout()
            "FAILURES" -> runner.runFailures()
            "AES_BEST_PRACTICE" -> bestPractice.runMessage()
            "AES_BEST_PRACTICE_CHUNKS" -> bestPractice.runChunks()
            "AES_BIOMETRIC" -> return encryptWithBiometric()
            else -> return
        }
        showResult(result)
    }

    /** A key that needs a strong biometric for every use: generateKey, initEncrypt, BiometricPrompt, finish. */
    private fun encryptWithBiometric() {
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            showResult(ExampleResult("Biometric AES-GCM", listOf(ResultLine("not available", "Enroll a strong biometric first."))))
            return
        }
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        try {
            vault.deleteKey(ALIAS)
            vault.generateKey(ALIAS, AESKeyOptions(protection))
            val operation = vault.initEncrypt(ALIAS, "Transfer 10 to account 42".toByteArray())

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        decryptWithBiometric(vault, operation.finish())
                    } catch (e: CryptoVaultException) {
                        showResult(ExampleResult("Biometric AES-GCM", listOf(ResultLine("error code", e.code.name))))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    showResult(ExampleResult("Biometric AES-GCM", listOf(ResultLine("prompt closed", errString.toString()))))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric AES-GCM")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
        } catch (e: CryptoVaultException) {
            showResult(ExampleResult("Biometric AES-GCM", listOf(ResultLine("error code", e.code.name))))
        }
    }

    /** Decrypting is another use of the key, so it asks again. */
    private fun decryptWithBiometric(vault: CryptoVaultAESAndroidKeyStore, payload: ByteArray) {
        val operation = vault.initDecrypt(ALIAS, payload)

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                // scenario() shows a CryptoVaultException as the result.
                showResult(
                    scenario("Biometric AES-GCM") {
                        listOf(
                            ResultLine("payload bytes", payload.size.toString()),
                            ResultLine("decrypted", String(operation.finish())),
                        )
                    },
                )
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                showResult(ExampleResult("Biometric AES-GCM", listOf(ResultLine("prompt closed", errString.toString()))))
            }
        }
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Biometric AES-GCM")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()
        BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
            .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
    }

    private companion object {
        const val ALIAS = "biometric_aes"
    }
}
