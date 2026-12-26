package com.fadlurahmanfdev.example.presentation

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.DemoLog
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.base64
import com.fadlurahmanfdev.example.data.verdict
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.PayloadHeader

class AESExampleActivity : AlgorithmExampleActivity() {
    override val toolbarTitle: String = "AES Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Encrypt Decrypt Software Best Practice",
            desc = "The app holds the key.",
            enum = "SOFTWARE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Encrypt Decrypt Keystore Best Practice",
            desc = "The key stays in Android Keystore.",
            enum = "KEYSTORE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Large Data",
            desc = "Encrypt in chunks.",
            enum = "LARGE_DATA",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Biometric Encrypt",
            desc = "Asks for your biometric.",
            enum = "BIOMETRIC_ENCRYPT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Biometric Decrypt",
            desc = "Encrypt first.",
            enum = "BIOMETRIC_DECRYPT",
        ),
    )

    /** Kept in memory only, so decrypt works after encrypt. */
    private var payload: ByteArray? = null

    override fun onClicked(item: FeatureModel) {
        when (item.enum) {
            "SOFTWARE" -> encryptDecryptSoftware()
            "KEYSTORE" -> encryptDecryptKeystore()
            "LARGE_DATA" -> encryptLargeData()
            "BIOMETRIC_ENCRYPT" -> encryptWithBiometric()
            "BIOMETRIC_DECRYPT" -> decryptWithBiometric()
        }
    }

    private fun encryptDecryptSoftware() {
        val log = DemoLog()
        try {
            val aes = CryptoVaultAES.create()
            val key = aes.generateKey()
            log.add("generateKey()", key.base64())

            // The version, key ID and aad are this app's contract. See domain/contract.
            val payload = AeadContract.seal(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, DATA)
            log.add("encrypt()", payload.base64())
            val opened = AeadContract.open(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, payload)
            log.add("decrypt()", String(opened!!))

            payload[payload.lastIndex] = (payload.last() + 1).toByte()
            val changed = AeadContract.open(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, payload)
            log.add("decrypt() after changing a byte", (changed != null).verdict())
            key.fill(0)
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("AES software key", log)
    }

    private fun encryptDecryptKeystore() {
        val log = DemoLog()
        try {
            val vault = CryptoVaultAESAndroidKeyStore.create()
            vault.deleteKey(KEYSTORE_ALIAS)
            vault.generateKey(KEYSTORE_ALIAS)
            log.add("generateKey()", KEYSTORE_ALIAS)

            // Same contract as the software key: a header in front, and the aad binds the record.
            val aad = AeadContract.aad(ExampleLabels.NOTE, KEY_ID, RECORD_ID)
            val payload = PayloadHeader.write(KEY_ID) + vault.encrypt(KEYSTORE_ALIAS, DATA, aad)
            log.add("encrypt()", payload.base64())
            val body = PayloadHeader.read(payload)!!.body
            log.add("decrypt()", String(vault.decrypt(KEYSTORE_ALIAS, body, aad)))

            body[body.lastIndex] = (body.last() + 1).toByte()
            log.add("decrypt() after changing a byte", "expect INTEGRITY_CHECK_FAILED")
            vault.decrypt(KEYSTORE_ALIAS, body, aad)
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("AES Keystore key", log)
    }

    private fun encryptLargeData() {
        val log = DemoLog()
        try {
            val aes = CryptoVaultAES.create()
            val key = aes.generateKey()
            log.add("generateKey()", key.base64())

            val data = ByteArray(50) { it.toByte() }
            val chunks = data.toList().chunked(20).map { it.toByteArray() }
            // Each chunk binds its index and a "last chunk" flag, so none can be dropped or moved.
            val sealed = chunks.mapIndexed { index, chunk ->
                val extra = AeadContract.chunkExtra(index, index == chunks.lastIndex)
                AeadContract.seal(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, chunk, extra)
            }
            log.add("encrypt()", "${data.size} bytes in ${sealed.size} chunks")

            val opened = sealed.mapIndexed { index, chunk ->
                val extra = AeadContract.chunkExtra(index, index == sealed.lastIndex)
                AeadContract.open(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, chunk, extra)!!
            }
            val joined = opened.reduce { all, next -> all + next }
            log.add("decrypt()", "same as the input: ${joined.contentEquals(data)}")

            val last = sealed.last()
            last[last.lastIndex] = (last.last() + 1).toByte()
            val extra = AeadContract.chunkExtra(sealed.lastIndex, true)
            val changed = AeadContract.open(aes, key, KEY_ID, ExampleLabels.NOTE, RECORD_ID, last, extra)
            log.add("decrypt() after changing a byte", (changed != null).verdict())
            key.fill(0)
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("AES large data", log)
    }

    private fun encryptWithBiometric() {
        val log = DemoLog()
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            log.add("not available", "Enroll a strong biometric first.")
            show("Biometric AES-GCM encrypt", log)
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
                    show("Biometric AES-GCM encrypt", log)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    show("Biometric AES-GCM encrypt", log)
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
            show("Biometric AES-GCM encrypt", log)
        }
    }

    private fun decryptWithBiometric() {
        val log = DemoLog()
        val input = payload
        if (input == null) {
            log.add("nothing to decrypt", "Run \"Biometric Encrypt\" first.")
            show("Biometric AES-GCM decrypt", log)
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
                    show("Biometric AES-GCM decrypt", log)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log.add("prompt closed", errString)
                    show("Biometric AES-GCM decrypt", log)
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
            show("Biometric AES-GCM decrypt", log)
        }
    }

    private companion object {
        const val ALIAS = "biometric_aes"
        const val KEYSTORE_ALIAS = "example_aes"
        const val KEY_ID = "key-1"
        const val RECORD_ID = "note-1"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
