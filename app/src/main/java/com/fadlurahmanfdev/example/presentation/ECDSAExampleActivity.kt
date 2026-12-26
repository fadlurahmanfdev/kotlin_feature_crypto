package com.fadlurahmanfdev.example.presentation

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.DemoLog
import com.fadlurahmanfdev.example.domain.runner.EcdsaDerBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.EcdsaExampleRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.base64

class ECDSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = EcdsaExampleRunner()
    private val bestPractice = SigningBestPracticeRunner(SignatureScheme.ecdsa())
    private val derBestPractice = EcdsaDerBestPracticeRunner()

    override val toolbarTitle: String = "ECDSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Sign and verify message",
            desc = "Raw call: generate a P-256 key pair, sign the bytes you pass, and verify the 64-byte signature.",
            enum = "ECDSA_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Changed data",
            desc = "A signature stops being valid when the data or a signature byte changes.",
            enum = "ECDSA_TAMPER",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Sign and verify (Keystore)",
            desc = "Generate a P-256 signing key inside Android Keystore, sign, and verify with both vaults.",
            enum = "ECDSA_KEYSTORE_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: signed challenge",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry, other label and revoked keys are rejected.",
            enum = "ECDSA_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: DER signature for a server",
            desc = "The library gives raw r|s. Your protocol may need DER: convert it in your app, with strict checks, and verify with plain Java.",
            enum = "ECDSA_DER_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: biometric sign",
            desc = "A strong biometric for every use: initSign, BiometricPrompt, finish.",
            enum = "ECDSA_BIOMETRIC_SIGN",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: biometric verify",
            desc = "Verifies what biometric sign made. It uses the public key, so no prompt.",
            enum = "ECDSA_BIOMETRIC_VERIFY",
        ),
    )

    /** Kept in memory only, so verify works after sign. */
    private var signature: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ECDSA_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ECDSA_TAMPER" -> runner.runTamperChecks()
            "ECDSA_BEST_PRACTICE" -> bestPractice.run()
            "ECDSA_DER_BEST_PRACTICE" -> derBestPractice.run()
            "ECDSA_KEYSTORE_SIGN_VERIFY" -> runner.runKeyStoreSignAndVerify(this)
            "ECDSA_BIOMETRIC_SIGN" -> return signWithBiometric()
            "ECDSA_BIOMETRIC_VERIFY" -> return verifySignature()
            else -> return
        }
        showResult(result)
    }

    private fun signWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            showResult(ExampleResult("Biometric ECDSA sign", log.lines))
            return
        }
        val vault = CryptoVaultECDSAAndroidKeyStore.create()
        val protection = KeyProtection(
            userAuthenticationValiditySeconds = 0, // every use
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )
        signature = null
        try {
            vault.deleteKey(ALIAS)
            vault.generateKey(ALIAS, ECKeyOptions(protection))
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
                    showResult(ExampleResult("Biometric ECDSA sign", log.lines))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    showResult(ExampleResult("Biometric ECDSA sign", log.lines))
                }
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Biometric ECDSA sign")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.signature))
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
            showResult(ExampleResult("Biometric ECDSA sign", log.lines))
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
                val verified = CryptoVaultECDSAAndroidKeyStore.create().verify(ALIAS, DATA, signature)
                log.add("verify()", verified)
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
        }
        showResult(ExampleResult("Biometric ECDSA verify", log.lines))
    }

    private companion object {
        const val ALIAS = "biometric_ecdsa"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
