package com.fadlurahmanfdev.example.presentation

import android.os.Build
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.runner.RsaBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.RsaExampleRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.scenario
import com.fadlurahmanfdev.example.domain.runner.unsupported
import kotlin.concurrent.thread

class RSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = RsaExampleRunner()
    private val oaepBestPractice = RsaBestPracticeRunner()
    private val pssBestPractice = SigningBestPracticeRunner(SignatureScheme.rsaPss())

    override val toolbarTitle: String = "RSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Encrypt and decrypt (OAEP)",
            desc = "Raw calls: encrypt a short message with a public key and decrypt it with the private key.",
            enum = "RSA_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Limits and failures (OAEP)",
            desc = "The most OAEP can encrypt. Wrong key, changed byte and short input give one error.",
            enum = "RSA_OAEP_LIMITS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Flow: Sign and verify (PSS)",
            desc = "Raw call: sign the bytes you pass with RSA-PSS, then check what a changed message does.",
            enum = "RSA_PSS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Decrypt with Keystore key (OAEP)",
            desc = "Create a decryption key in Android Keystore and decrypt what the software vault encrypted. API 35+.",
            enum = "RSA_KEYSTORE_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Flow: Sign with Keystore key (PSS)",
            desc = "Create a signing key in Android Keystore and verify its signature with both vaults.",
            enum = "RSA_KEYSTORE_PSS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Best practice: send data to a public key",
            desc = "A fresh AES key per message wrapped with OAEP, version and key ID, aad. A wrong key, record or byte is rejected.",
            enum = "RSA_OAEP_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Best practice: signed challenge (PSS)",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry and revoked keys are rejected.",
            enum = "RSA_PSS_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Best practice: biometric per use (OAEP, API 35+)",
            desc = "A strong biometric for every use: init, BiometricPrompt.CryptoObject, finish.",
            enum = "RSA_OAEP_BIOMETRIC",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Best practice: biometric per use (PSS)",
            desc = "A strong biometric for every use: init, BiometricPrompt.CryptoObject, finish.",
            enum = "RSA_PSS_BIOMETRIC",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val run: () -> ExampleResult = when (item.enum) {
            "RSA_OAEP" -> runner::runEncryptDecrypt
            "RSA_OAEP_LIMITS" -> runner::runLimitsAndFailures
            "RSA_PSS" -> runner::runSignVerify
            "RSA_OAEP_BEST_PRACTICE" -> oaepBestPractice::run
            "RSA_PSS_BEST_PRACTICE" -> pssBestPractice::run
            "RSA_KEYSTORE_OAEP" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                { runner.runKeystoreEncryptDecrypt(applicationContext) }
            } else {
                { unsupported("RSA-OAEP Keystore decrypt", "Android 15") }
            }
            "RSA_KEYSTORE_PSS" -> { { runner.runKeystoreSignVerify(applicationContext) } }
            "RSA_OAEP_BIOMETRIC" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                return decryptWithBiometric()
            } else {
                { unsupported("Biometric RSA-OAEP", "Android 15") }
            }
            "RSA_PSS_BIOMETRIC" -> return signWithBiometric()
            else -> return
        }
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread { val result = run(); runOnUiThread { showResult(result) } }
    }

    /** A key that needs a strong biometric for every use: generateKey, initDecrypt, BiometricPrompt, finish. */
    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun decryptWithBiometric() {
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            showResult(ExampleResult("Biometric RSA-OAEP", listOf(ResultLine("not available", "Enroll a strong biometric first."))))
            return
        }
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                vault.deleteKey(ALIAS)
                vault.generateKey(ALIAS, RSAKeyOptions(protection = protection))
                // Encryption uses the public key, so it needs no authentication.
                val encrypted = vault.encrypt(ALIAS, "Transfer 10 to account 42".toByteArray())
                val operation = vault.initDecrypt(ALIAS, encrypted)
                runOnUiThread {
                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            // scenario() shows a CryptoVaultException as the result.
                            showResult(
                                scenario("Biometric RSA-OAEP") {
                                    listOf(ResultLine("decrypted", String(operation.finish())))
                                },
                            )
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            showResult(ExampleResult("Biometric RSA-OAEP", listOf(ResultLine("prompt closed", errString.toString()))))
                        }
                    }
                    val promptInfo = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Biometric RSA-OAEP")
                        .setAllowedAuthenticators(BIOMETRIC_STRONG)
                        .setNegativeButtonText("Cancel")
                        .build()
                    BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                        .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
                }
            } catch (e: CryptoVaultException) {
                runOnUiThread { showResult(ExampleResult("Biometric RSA-OAEP", listOf(ResultLine("error code", e.code.name)))) }
            }
        }
    }

    /** A key that needs a strong biometric for every use: generateKey, initSign, BiometricPrompt, finish. */
    private fun signWithBiometric() {
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            showResult(ExampleResult("Biometric RSA-PSS", listOf(ResultLine("not available", "Enroll a strong biometric first."))))
            return
        }
        val vault = CryptoVaultRSAPSSAndroidKeyStore.create()
        val data = "Transfer 10 to account 42".toByteArray()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                vault.deleteKey(ALIAS)
                vault.generateKey(ALIAS, RSAKeyOptions(protection = protection))
                val operation = vault.initSign(ALIAS, data)
                runOnUiThread {
                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            // scenario() shows a CryptoVaultException as the result.
                            showResult(
                                scenario("Biometric RSA-PSS") {
                                    val signature = operation.finish()
                                    listOf(ResultLine("signature verified", vault.verify(ALIAS, data, signature).toString()))
                                },
                            )
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            showResult(ExampleResult("Biometric RSA-PSS", listOf(ResultLine("prompt closed", errString.toString()))))
                        }
                    }
                    val promptInfo = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Biometric RSA-PSS")
                        .setAllowedAuthenticators(BIOMETRIC_STRONG)
                        .setNegativeButtonText("Cancel")
                        .build()
                    BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                        .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.signature))
                }
            } catch (e: CryptoVaultException) {
                runOnUiThread { showResult(ExampleResult("Biometric RSA-PSS", listOf(ResultLine("error code", e.code.name)))) }
            }
        }
    }

    private companion object {
        const val ALIAS = "biometric_rsa"
    }
}
