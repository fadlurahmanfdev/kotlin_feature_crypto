package com.fadlurahmanfdev.example.presentation

import android.os.Build
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.DemoLog
import com.fadlurahmanfdev.example.domain.runner.Ed25519ExampleRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.base64
import com.fadlurahmanfdev.example.domain.runner.unsupported

class ED25519ExampleActivity : AlgorithmExampleActivity() {

    private val runner = Ed25519ExampleRunner()
    private val bestPractice = SigningBestPracticeRunner(SignatureScheme.ed25519())

    override val toolbarTitle: String = "ED25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Sign and verify message",
            desc = "Raw call: generate an ED25519 key pair, sign the bytes you pass, and verify the 64-byte signature.",
            enum = "ED25519_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Changed data",
            desc = "A signature stops being valid when the data or a signature byte changes.",
            enum = "ED25519_TAMPER",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Sign and verify (Keystore)",
            desc = "Generate an Ed25519 key inside Android Keystore, sign, and verify with both vaults. API 33+.",
            enum = "ED25519_KEYSTORE_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Best practice: signed challenge",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry, other label and revoked keys are rejected.",
            enum = "ED25519_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Best practice: biometric sign (API 33+)",
            desc = "A strong biometric for every use: initSign, BiometricPrompt, finish.",
            enum = "ED25519_BIOMETRIC_SIGN",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Best practice: biometric verify (API 33+)",
            desc = "Verifies what biometric sign made. It uses the public key, so no prompt.",
            enum = "ED25519_BIOMETRIC_VERIFY",
        ),
    )

    /** Kept in memory only, so verify works after sign. */
    private var signature: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ED25519_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ED25519_TAMPER" -> runner.runTamperChecks()
            "ED25519_BEST_PRACTICE" -> bestPractice.run()
            "ED25519_KEYSTORE_SIGN_VERIFY" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runner.runKeyStoreSignAndVerify()
            } else {
                unsupported("ED25519 Keystore sign and verify", "Android 13")
            }
            "ED25519_BIOMETRIC_SIGN" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return signWithBiometric()
            } else {
                unsupported("Biometric Ed25519 sign", "Android 13")
            }
            "ED25519_BIOMETRIC_VERIFY" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return verifySignature()
            } else {
                unsupported("Biometric Ed25519 verify", "Android 13")
            }
            else -> return
        }
        showResult(result)
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun signWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            showResult(ExampleResult("Biometric Ed25519 sign", log.lines))
            return
        }
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        signature = null
        try {
            vault.deleteKey(ALIAS)
            vault.generateKey(ALIAS, Ed25519KeyOptions(protection))
            log.add("generateKey()", "new key for every use")
            val operation = vault.initSign(ALIAS, DATA)
            log.add("initSign()", "waiting for biometric")

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val output = operation.finish()
                        signature = output
                        log.add("finish(), signature (base64)", output.base64())
                    } catch (e: CryptoVaultException) {
                        log.add("error code", e.code.name)
                    }
                    showResult(ExampleResult("Biometric Ed25519 sign", log.lines))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    showResult(ExampleResult("Biometric Ed25519 sign", log.lines))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric Ed25519 sign")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.signature))
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
            showResult(ExampleResult("Biometric Ed25519 sign", log.lines))
        }
    }

    /** Verifying uses the public key, so it needs no biometric. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun verifySignature() {
        val log = DemoLog()
        val signature = signature
        if (signature == null) {
            log.add("nothing to verify", "Run \"biometric sign\" first.")
        } else {
            try {
                val verified = CryptoVaultED25519AndroidKeyStore.create().verify(ALIAS, DATA, signature)
                log.add("verify()", verified)
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
        }
        showResult(ExampleResult("Biometric Ed25519 verify", log.lines))
    }

    private companion object {
        const val ALIAS = "biometric_ed25519"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
