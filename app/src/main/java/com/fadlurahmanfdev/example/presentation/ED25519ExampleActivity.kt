package com.fadlurahmanfdev.example.presentation

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.DemoLog
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.base64
import com.fadlurahmanfdev.example.data.verdict
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import com.fadlurahmanfdev.example.domain.recipient.ExampleRecipient

class ED25519ExampleActivity : AlgorithmExampleActivity() {
    override val toolbarTitle: String = "ED25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Sign & Verify Software Key Best Practice",
            desc = "The app holds the key.",
            enum = "SIGN_SOFTWARE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Sign & Verify Keystore Key Best Practice",
            desc = "The key stays in Android Keystore. Android 13+.",
            enum = "SIGN_KEYSTORE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Biometric Sign",
            desc = "Asks for your biometric. Android 13+.",
            enum = "BIOMETRIC_SIGN",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Biometric Verify",
            desc = "Sign first. Android 13+.",
            enum = "BIOMETRIC_VERIFY",
        ),
    )

    /** Kept in memory only, so verify works after sign. */
    private var signature: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        when (item.enum) {
            "SIGN_SOFTWARE" -> signVerifySoftware()
            "SIGN_KEYSTORE" -> signVerifyKeystore()
            "BIOMETRIC_SIGN" -> signWithBiometric()
            "BIOMETRIC_VERIFY" -> verifySignature()
        }
    }

    private fun signVerifySoftware() {
        val log = DemoLog()
        try {
            val software = CryptoVaultED25519.create()
            val key = software.generateKey()
            log.add("generateKey()", key.publicKeyBytes.base64())

            // The server's side of the flow. See domain/recipient.
            val recipient = ExampleRecipient(
                verifier = { publicKey, message, signature -> software.verify(publicKey, message, signature) },
                signatureBytes = SIGNATURE_BYTES,
            )

            val enrollment = recipient.challenges.issue(USER)
            val enrollMessage = SignedMessageContract.message(
                ExampleLabels.ENROLL, KEY_ID, USER, enrollment.value, enrollment.expiresAt, key.publicKeyBytes,
            )
            val enrollPayload = SignedMessageContract.pack(KEY_ID, software.sign(key.privateKeyBytes, enrollMessage))
            val enrolled = recipient.enroll(USER, key.publicKeyBytes, enrollment.value, enrollPayload)
            log.add("enroll public key", enrolled.verdict())

            val challenge = recipient.challenges.issue(USER)
            val message = SignedMessageContract.message(
                ExampleLabels.LOGIN, KEY_ID, USER, challenge.value, challenge.expiresAt, DATA,
            )
            val payload = SignedMessageContract.pack(KEY_ID, software.sign(key.privateKeyBytes, message))
            log.add("sign()", payload.base64())
            val verified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, challenge.value, payload, DATA)
            log.add("verify()", verified.verdict())

            val next = recipient.challenges.issue(USER)
            val nextMessage = SignedMessageContract.message(
                ExampleLabels.LOGIN, KEY_ID, USER, next.value, next.expiresAt, DATA,
            )
            val changed = SignedMessageContract.pack(KEY_ID, software.sign(key.privateKeyBytes, nextMessage))
            changed[changed.lastIndex] = (changed.last() + 1).toByte()
            val changedVerified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, next.value, changed, DATA)
            log.add("verify() after changing a byte", changedVerified.verdict())
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("Ed25519 software key", log)
    }

    private fun signVerifyKeystore() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            log.add("not supported", "Needs Android 13 or newer.")
            show("Ed25519 Keystore key", log)
            return
        }
        try {
            val vault = CryptoVaultED25519AndroidKeyStore.create()
            vault.deleteKey(KEYSTORE_ALIAS)
            val publicKey = vault.generateKey(KEYSTORE_ALIAS)
            log.add("generateKey()", publicKey.base64())

            // The server's side of the flow. See domain/recipient.
            val recipient = ExampleRecipient(
                verifier = { publicKey, message, signature -> CryptoVaultED25519.create().verify(publicKey, message, signature) },
                signatureBytes = SIGNATURE_BYTES,
            )

            val enrollment = recipient.challenges.issue(USER)
            val enrollMessage = SignedMessageContract.message(
                ExampleLabels.ENROLL, KEY_ID, USER, enrollment.value, enrollment.expiresAt, publicKey,
            )
            val enrollPayload = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_ALIAS, enrollMessage))
            val enrolled = recipient.enroll(USER, publicKey, enrollment.value, enrollPayload)
            log.add("enroll public key", enrolled.verdict())

            val challenge = recipient.challenges.issue(USER)
            val message = SignedMessageContract.message(
                ExampleLabels.LOGIN, KEY_ID, USER, challenge.value, challenge.expiresAt, DATA,
            )
            val payload = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_ALIAS, message))
            log.add("sign()", payload.base64())
            val verified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, challenge.value, payload, DATA)
            log.add("verify()", verified.verdict())

            val next = recipient.challenges.issue(USER)
            val nextMessage = SignedMessageContract.message(
                ExampleLabels.LOGIN, KEY_ID, USER, next.value, next.expiresAt, DATA,
            )
            val changed = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_ALIAS, nextMessage))
            changed[changed.lastIndex] = (changed.last() + 1).toByte()
            val changedVerified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, next.value, changed, DATA)
            log.add("verify() after changing a byte", changedVerified.verdict())
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("Ed25519 Keystore key", log)
    }

    private fun signWithBiometric() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            log.add("not supported", "Needs Android 13 or newer.")
            show("Biometric Ed25519 sign", log)
            return
        }
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            show("Biometric Ed25519 sign", log)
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
                    show("Biometric Ed25519 sign", log)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    show("Biometric Ed25519 sign", log)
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
            show("Biometric Ed25519 sign", log)
        }
    }

    /** Verifying uses the public key, so it needs no biometric. */
    private fun verifySignature() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            log.add("not supported", "Needs Android 13 or newer.")
            show("Biometric Ed25519 verify", log)
            return
        }
        val signature = signature
        if (signature == null) {
            log.add("nothing to verify", "Run \"Biometric Sign\" first.")
        } else {
            try {
                val verified = CryptoVaultED25519AndroidKeyStore.create().verify(ALIAS, DATA, signature)
                log.add("verify()", verified)
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
        }
        show("Biometric Ed25519 verify", log)
    }

    private companion object {
        const val ALIAS = "biometric_ed25519"
        const val KEYSTORE_ALIAS = "example_ed25519"
        const val USER = "account-42"
        const val KEY_ID = "key-1"
        const val SIGNATURE_BYTES = 64
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
