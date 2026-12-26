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
import com.fadlurahmanfdev.example.domain.runner.DemoLog
import com.fadlurahmanfdev.example.domain.runner.RsaBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.RsaExampleRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.base64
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
            title = "Best practice: biometric encrypt (OAEP, API 35+)",
            desc = "Makes a key that needs a biometric to decrypt. Encrypting needs no prompt.",
            enum = "RSA_OAEP_BIOMETRIC_ENCRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Best practice: biometric decrypt (OAEP, API 35+)",
            desc = "Decrypts what biometric encrypt made: initDecrypt, BiometricPrompt, finish.",
            enum = "RSA_OAEP_BIOMETRIC_DECRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Best practice: biometric sign (PSS)",
            desc = "A strong biometric for every use: initSign, BiometricPrompt, finish.",
            enum = "RSA_PSS_BIOMETRIC_SIGN",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Best practice: biometric verify (PSS)",
            desc = "Verifies what biometric sign made. It uses the public key, so no prompt.",
            enum = "RSA_PSS_BIOMETRIC_VERIFY",
        ),
    )

    /** Kept in memory only, so decrypt and verify work after encrypt and sign. */
    private var encrypted: ByteArray? = null
    private var signature: ByteArray? = null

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
            "RSA_OAEP_BIOMETRIC_ENCRYPT" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                return encryptForBiometricKey()
            } else {
                { unsupported("Biometric RSA-OAEP encrypt", "Android 15") }
            }
            "RSA_OAEP_BIOMETRIC_DECRYPT" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                return decryptWithBiometric()
            } else {
                { unsupported("Biometric RSA-OAEP decrypt", "Android 15") }
            }
            "RSA_PSS_BIOMETRIC_SIGN" -> return signWithBiometric()
            "RSA_PSS_BIOMETRIC_VERIFY" -> return verifySignature()
            else -> return
        }
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread { val result = run(); runOnUiThread { showResult(result) } }
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun encryptForBiometricKey() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            showResult(ExampleResult("Biometric RSA-OAEP encrypt", log.lines))
            return
        }
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        encrypted = null
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                vault.deleteKey(OAEP_ALIAS)
                vault.generateKey(OAEP_ALIAS, RSAKeyOptions(protection = protection))
                log.add("generateKey()", "new key for every use")
                // Encryption uses the public key, so it needs no biometric.
                val output = vault.encrypt(OAEP_ALIAS, DATA)
                encrypted = output
                log.add("encrypt(), encrypted (base64)", output.base64())
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
            runOnUiThread { showResult(ExampleResult("Biometric RSA-OAEP encrypt", log.lines)) }
        }
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    private fun decryptWithBiometric() {
        val log = DemoLog()
        val input = encrypted
        if (input == null) {
            log.add("nothing to decrypt", "Run \"biometric encrypt\" first.")
            showResult(ExampleResult("Biometric RSA-OAEP decrypt", log.lines))
            return
        }
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        try {
            val operation = vault.initDecrypt(OAEP_ALIAS, input)
            log.add("initDecrypt()", "waiting for biometric")

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val plainText = operation.finish()
                        log.add("finish(), decrypted", String(plainText))
                    } catch (e: CryptoVaultException) {
                        log.add("error code", e.code.name)
                    }
                    showResult(ExampleResult("Biometric RSA-OAEP decrypt", log.lines))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    showResult(ExampleResult("Biometric RSA-OAEP decrypt", log.lines))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric RSA-OAEP decrypt")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.cipher))
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
            showResult(ExampleResult("Biometric RSA-OAEP decrypt", log.lines))
        }
    }

    private fun signWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            showResult(ExampleResult("Biometric RSA-PSS sign", log.lines))
            return
        }
        val vault = CryptoVaultRSAPSSAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        signature = null
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                vault.deleteKey(PSS_ALIAS)
                vault.generateKey(PSS_ALIAS, RSAKeyOptions(protection = protection))
                log.add("generateKey()", "new key for every use")
                val operation = vault.initSign(PSS_ALIAS, DATA)
                log.add("initSign()", "waiting for biometric")
                runOnUiThread {
                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            try {
                                val output = operation.finish()
                                signature = output
                                log.add("finish(), signature (base64)", output.base64())
                            } catch (e: CryptoVaultException) {
                                log.add("error code", e.code.name)
                            }
                            showResult(ExampleResult("Biometric RSA-PSS sign", log.lines))
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            log.add("prompt closed", errString)
                            showResult(ExampleResult("Biometric RSA-PSS sign", log.lines))
                        }
                    }
                    val promptInfo = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Biometric RSA-PSS sign")
                        .setAllowedAuthenticators(BIOMETRIC_STRONG)
                        .setNegativeButtonText("Cancel")
                        .build()
                    BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                        .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.signature))
                }
            } catch (e: CryptoVaultException) {
                runOnUiThread {
                    log.add("error code", e.code.name)
                    showResult(ExampleResult("Biometric RSA-PSS sign", log.lines))
                }
            }
        }
    }

    /** Verifying uses the public key, so it needs no biometric. */
    private fun verifySignature() {
        val log = DemoLog()
        val signature = signature
        if (signature == null) {
            log.add("nothing to verify", "Run \"biometric sign\" first.")
        } else {
            try {
                val verified = CryptoVaultRSAPSSAndroidKeyStore.create().verify(PSS_ALIAS, DATA, signature)
                log.add("verify()", verified)
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
        }
        showResult(ExampleResult("Biometric RSA-PSS verify", log.lines))
    }

    private companion object {
        const val OAEP_ALIAS = "biometric_rsa_oaep"
        const val PSS_ALIAS = "biometric_rsa_pss"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
