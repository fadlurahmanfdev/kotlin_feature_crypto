package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.DemoLog
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.base64
import com.fadlurahmanfdev.example.data.verdict
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.KdfContract
import com.fadlurahmanfdev.example.domain.recipient.ChallengeStore

class X25519ExampleActivity : AlgorithmExampleActivity() {
    override val toolbarTitle: String = "X25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Key Agreement Software Best Practice",
            desc = "Both keys are held by the app.",
            enum = "SOFTWARE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Key Agreement Keystore Best Practice",
            desc = "The device key stays in Android Keystore. Android 13+.",
            enum = "KEYSTORE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        when (item.enum) {
            "SOFTWARE" -> agreeWithSoftwareKey()
            "KEYSTORE" -> agreeWithKeystoreKey()
        }
    }

    private fun agreeWithSoftwareKey() {
        val log = DemoLog()
        try {
            val vault = CryptoVaultX25519.create()
            val device = vault.generateKey()
            log.add("generateKey()", device.publicKeyBytes.base64())

            // The other side, for example a server: a new key pair in memory.
            val peerVault = CryptoVaultX25519.create()
            val peer = peerVault.generateKey()

            val challenge = ChallengeStore().issue(USER)
            val info = KdfContract.info(
                ExampleLabels.SESSION, peer.publicKeyBytes, device.publicKeyBytes, USER, challenge.value,
                KdfContract.SENDER_TO_RECIPIENT, canonical = { it },
            )
            val salt = KdfContract.salt(ExampleLabels.SESSION)

            val peerKey = peerVault.deriveAESKey(peer.privateKeyBytes, device.publicKeyBytes, info, salt)
            log.add("deriveAESKey(), other side", peerKey.base64())
            val deviceKey = vault.deriveAESKey(device.privateKeyBytes, peer.publicKeyBytes, info, salt)
            log.add("deriveAESKey(), this device", deviceKey.base64())

            val aes = CryptoVaultAES.create()
            val payload = AeadContract.seal(aes, peerKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, DATA)
            log.add("encrypt() on the other side", payload.base64())
            val opened = AeadContract.open(aes, deviceKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, payload)
            log.add("decrypt() on this device", String(opened!!))

            payload[payload.lastIndex] = (payload.last() + 1).toByte()
            val changed = AeadContract.open(aes, deviceKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, payload)
            log.add("decrypt() after changing a byte", (changed != null).verdict())
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("X25519 software key", log)
    }

    private fun agreeWithKeystoreKey() {
        val log = DemoLog()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            log.add("not supported", "Needs Android 13 or newer.")
            show("X25519 Keystore key", log)
            return
        }
        try {
            val vault = CryptoVaultX25519AndroidKeyStore.create()
            vault.deleteKey(ALIAS)
            val publicKey = vault.generateKey(ALIAS)
            log.add("generateKey()", publicKey.base64())

            // The other side, for example a server: a new key pair in memory.
            val peerVault = CryptoVaultX25519.create()
            val peer = peerVault.generateKey()

            val challenge = ChallengeStore().issue(USER)
            val info = KdfContract.info(
                ExampleLabels.SESSION, peer.publicKeyBytes, publicKey, USER, challenge.value,
                KdfContract.SENDER_TO_RECIPIENT, canonical = { it },
            )
            val salt = KdfContract.salt(ExampleLabels.SESSION)

            val peerKey = peerVault.deriveAESKey(peer.privateKeyBytes, publicKey, info, salt)
            log.add("deriveAESKey(), other side", peerKey.base64())
            val deviceKey = vault.deriveAESKey(ALIAS, peer.publicKeyBytes, info, salt)
            log.add("deriveAESKey(), this device", deviceKey.base64())

            val aes = CryptoVaultAES.create()
            val payload = AeadContract.seal(aes, peerKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, DATA)
            log.add("encrypt() on the other side", payload.base64())
            val opened = AeadContract.open(aes, deviceKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, payload)
            log.add("decrypt() on this device", String(opened!!))

            payload[payload.lastIndex] = (payload.last() + 1).toByte()
            val changed = AeadContract.open(aes, deviceKey, KEY_ID, ExampleLabels.SESSION, RECORD_ID, payload)
            log.add("decrypt() after changing a byte", (changed != null).verdict())
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        } finally {
            // A key for one exchange: delete it when you are done.
            CryptoVaultKeyStoreManager.create().deleteKey(ALIAS)
        }
        show("X25519 Keystore key", log)
    }

    private companion object {
        const val ALIAS = "example_x25519"
        const val USER = "device-7"
        const val KEY_ID = "session-key"
        const val RECORD_ID = "message-1"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
