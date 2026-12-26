package com.fadlurahmanfdev.example.presentation

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.DemoLog
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.base64
import com.fadlurahmanfdev.example.data.verdict
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.RsaKeyTransportContract
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import com.fadlurahmanfdev.example.domain.recipient.ExampleRecipient
import kotlin.concurrent.thread

class RSAExampleActivity : AlgorithmExampleActivity() {
    override val toolbarTitle: String = "RSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Encrypt Decrypt Software Best Practice",
            desc = "The app holds the key.",
            enum = "SOFTWARE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Encrypt Decrypt Keystore Best Practice",
            desc = "The key stays in Android Keystore. Android 15+.",
            enum = "KEYSTORE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Sign & Verify Software Best Practice",
            desc = "The app holds the key.",
            enum = "SIGN_SOFTWARE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Sign & Verify Keystore Best Practice",
            desc = "The key stays in Android Keystore.",
            enum = "SIGN_KEYSTORE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Biometric Encrypt",
            desc = "No prompt. Android 15+.",
            enum = "BIOMETRIC_ENCRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Biometric Decrypt",
            desc = "Encrypt first. Android 15+.",
            enum = "BIOMETRIC_DECRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Biometric Sign",
            desc = "Asks for your biometric.",
            enum = "BIOMETRIC_SIGN",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Biometric Verify",
            desc = "Sign first.",
            enum = "BIOMETRIC_VERIFY",
        ),
    )

    /** Kept in memory only, so decrypt and verify work after encrypt and sign. */
    private var encrypted: ByteArray? = null
    private var signature: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        when (item.enum) {
            "SOFTWARE" -> encryptDecryptSoftware()
            "KEYSTORE" -> encryptDecryptKeystore()
            "SIGN_SOFTWARE" -> signVerifySoftware()
            "SIGN_KEYSTORE" -> signVerifyKeystore()
            "BIOMETRIC_ENCRYPT" -> encryptForBiometricKey()
            "BIOMETRIC_DECRYPT" -> decryptWithBiometric()
            "BIOMETRIC_SIGN" -> signWithBiometric()
            "BIOMETRIC_VERIFY" -> verifySignature()
        }
    }

    private fun encryptDecryptSoftware() {
        val log = DemoLog()
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                val key = CryptoVaultRSAOAEP.create().generateKey()
                log.add("generateKey()", key.publicKeyBytes.base64())
                val oaep = CryptoVaultRSAOAEP.create()
                val aes = CryptoVaultAES.create()

                // RSA encrypts a new AES key, and AES encrypts the data. See domain/contract.
                val payload = RsaKeyTransportContract.seal(oaep, aes, key.publicKeyBytes, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, DATA)
                log.add("encrypt()", payload.base64())
                val unwrap: (ByteArray) -> ByteArray = { oaep.decrypt(key.privateKeyBytes, it) }
                val opened = RsaKeyTransportContract.open(
                    aes, unwrap, MODULUS_BYTES, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, payload,
                )
                log.add("decrypt()", String(opened!!))

                payload[payload.lastIndex] = (payload.last() + 1).toByte()
                val changed = RsaKeyTransportContract.open(
                    aes, unwrap, MODULUS_BYTES, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, payload,
                )
                log.add("decrypt() after changing a byte", (changed != null).verdict())
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
            show("RSA software key", log)
        }
    }

    private fun encryptDecryptKeystore() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            log.add("not supported", "Needs Android 15 or newer.")
            show("RSA Keystore key", log)
            return
        }
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
                vault.deleteKey(KEYSTORE_ALIAS)
                val publicKey = vault.generateKey(KEYSTORE_ALIAS, RSAKeyOptions(keySize = 3072, fallbackKeySize = null))
                log.add("generateKey()", publicKey.base64())
                val oaep = CryptoVaultRSAOAEP.create()
                val aes = CryptoVaultAES.create()

                // RSA encrypts a new AES key, and AES encrypts the data. See domain/contract.
                val payload = RsaKeyTransportContract.seal(oaep, aes, publicKey, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, DATA)
                log.add("encrypt()", payload.base64())
                val unwrap: (ByteArray) -> ByteArray = { vault.decrypt(KEYSTORE_ALIAS, it) }
                val opened = RsaKeyTransportContract.open(
                    aes, unwrap, MODULUS_BYTES, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, payload,
                )
                log.add("decrypt()", String(opened!!))

                payload[payload.lastIndex] = (payload.last() + 1).toByte()
                val changed = RsaKeyTransportContract.open(
                    aes, unwrap, MODULUS_BYTES, KEY_ID, ExampleLabels.KEY_TRANSPORT, RECORD_ID, payload,
                )
                log.add("decrypt() after changing a byte", (changed != null).verdict())
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
            show("RSA Keystore key", log)
        }
    }

    private fun signVerifySoftware() {
        val log = DemoLog()
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                val pss = CryptoVaultRSAPSS.create()
                val key = pss.generateKey()
                log.add("generateKey()", key.publicKeyBytes.base64())

                // The server's side of the flow. See domain/recipient.
                val recipient = ExampleRecipient(
                    verifier = { publicKey, message, signature -> pss.verify(publicKey, message, signature) },
                    signatureBytes = MODULUS_BYTES,
                )

                val enrollment = recipient.challenges.issue(USER)
                val enrollMessage = SignedMessageContract.message(
                    ExampleLabels.ENROLL, KEY_ID, USER, enrollment.value, enrollment.expiresAt, key.publicKeyBytes,
                )
                val enrollPayload = SignedMessageContract.pack(KEY_ID, pss.sign(key.privateKeyBytes, enrollMessage))
                val enrolled = recipient.enroll(USER, key.publicKeyBytes, enrollment.value, enrollPayload)
                log.add("enroll public key", enrolled.verdict())

                val challenge = recipient.challenges.issue(USER)
                val message = SignedMessageContract.message(
                    ExampleLabels.LOGIN, KEY_ID, USER, challenge.value, challenge.expiresAt, DATA,
                )
                val payload = SignedMessageContract.pack(KEY_ID, pss.sign(key.privateKeyBytes, message))
                log.add("sign()", payload.base64())
                val verified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, challenge.value, payload, DATA)
                log.add("verify()", verified.verdict())

                val next = recipient.challenges.issue(USER)
                val nextMessage = SignedMessageContract.message(
                    ExampleLabels.LOGIN, KEY_ID, USER, next.value, next.expiresAt, DATA,
                )
                val changed = SignedMessageContract.pack(KEY_ID, pss.sign(key.privateKeyBytes, nextMessage))
                changed[changed.lastIndex] = (changed.last() + 1).toByte()
                val changedVerified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, next.value, changed, DATA)
                log.add("verify() after changing a byte", changedVerified.verdict())
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
            show("RSA-PSS software key", log)
        }
    }

    private fun signVerifyKeystore() {
        val log = DemoLog()
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread {
            try {
                val vault = CryptoVaultRSAPSSAndroidKeyStore.create()
                vault.deleteKey(KEYSTORE_SIGN_ALIAS)
                val publicKey = vault.generateKey(KEYSTORE_SIGN_ALIAS, RSAKeyOptions(keySize = 3072, fallbackKeySize = null))
                log.add("generateKey()", publicKey.base64())

                // The server's side of the flow. See domain/recipient.
                val recipient = ExampleRecipient(
                    verifier = { publicKey, message, signature -> CryptoVaultRSAPSS.create().verify(publicKey, message, signature) },
                    signatureBytes = MODULUS_BYTES,
                )

                val enrollment = recipient.challenges.issue(USER)
                val enrollMessage = SignedMessageContract.message(
                    ExampleLabels.ENROLL, KEY_ID, USER, enrollment.value, enrollment.expiresAt, publicKey,
                )
                val enrollPayload = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_SIGN_ALIAS, enrollMessage))
                val enrolled = recipient.enroll(USER, publicKey, enrollment.value, enrollPayload)
                log.add("enroll public key", enrolled.verdict())

                val challenge = recipient.challenges.issue(USER)
                val message = SignedMessageContract.message(
                    ExampleLabels.LOGIN, KEY_ID, USER, challenge.value, challenge.expiresAt, DATA,
                )
                val payload = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_SIGN_ALIAS, message))
                log.add("sign()", payload.base64())
                val verified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, challenge.value, payload, DATA)
                log.add("verify()", verified.verdict())

                val next = recipient.challenges.issue(USER)
                val nextMessage = SignedMessageContract.message(
                    ExampleLabels.LOGIN, KEY_ID, USER, next.value, next.expiresAt, DATA,
                )
                val changed = SignedMessageContract.pack(KEY_ID, vault.sign(KEYSTORE_SIGN_ALIAS, nextMessage))
                changed[changed.lastIndex] = (changed.last() + 1).toByte()
                val changedVerified = recipient.verifyChallengeResponse(ExampleLabels.LOGIN, USER, next.value, changed, DATA)
                log.add("verify() after changing a byte", changedVerified.verdict())
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
            show("RSA-PSS Keystore key", log)
        }
    }

    private fun encryptForBiometricKey() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            log.add("not supported", "Needs Android 15 or newer.")
            show("Biometric RSA-OAEP encrypt", log)
            return
        }
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            show("Biometric RSA-OAEP encrypt", log)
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
            runOnUiThread { show("Biometric RSA-OAEP encrypt", log) }
        }
    }

    private fun decryptWithBiometric() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            log.add("not supported", "Needs Android 15 or newer.")
            show("Biometric RSA-OAEP decrypt", log)
            return
        }
        val input = encrypted
        if (input == null) {
            log.add("nothing to decrypt", "Run \"Biometric Encrypt\" first.")
            show("Biometric RSA-OAEP decrypt", log)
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
                    show("Biometric RSA-OAEP decrypt", log)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    show("Biometric RSA-OAEP decrypt", log)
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
            show("Biometric RSA-OAEP decrypt", log)
        }
    }

    private fun signWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            show("Biometric RSA-PSS sign", log)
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
                            show("Biometric RSA-PSS sign", log)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            log.add("prompt closed", errString)
                            show("Biometric RSA-PSS sign", log)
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
                    show("Biometric RSA-PSS sign", log)
                }
            }
        }
    }

    /** Verifying uses the public key, so it needs no biometric. */
    private fun verifySignature() {
        val log = DemoLog()
        val signature = signature
        if (signature == null) {
            log.add("nothing to verify", "Run \"Biometric Sign\" first.")
        } else {
            try {
                val verified = CryptoVaultRSAPSSAndroidKeyStore.create().verify(PSS_ALIAS, DATA, signature)
                log.add("verify()", verified)
            } catch (e: CryptoVaultException) {
                log.add("error code", e.code.name)
            }
        }
        show("Biometric RSA-PSS verify", log)
    }

    private companion object {
        const val OAEP_ALIAS = "biometric_rsa_oaep"
        const val PSS_ALIAS = "biometric_rsa_pss"
        const val KEYSTORE_ALIAS = "example_rsa_oaep"
        const val KEYSTORE_SIGN_ALIAS = "example_rsa_pss"
        const val RECORD_ID = "order-17"
        const val USER = "account-42"
        const val KEY_ID = "key-1"
        const val MODULUS_BYTES = 384
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
