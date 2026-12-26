package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.DemoLog
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.data.base64
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.HpkeContract
import com.fadlurahmanfdev.example.domain.recipient.ChallengeStore

class HPKEExampleActivity : AlgorithmExampleActivity() {
    override val toolbarTitle: String = "HPKE Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Pre-Quantum Best Practice",
            desc = "X25519. Works on every Android version.",
            enum = "PRE_QUANTUM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Post-Quantum Best Practice",
            desc = "X-Wing. Needs a new Android.",
            enum = "POST_QUANTUM",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        when (item.enum) {
            "PRE_QUANTUM" -> encryptPreQuantum()
            "POST_QUANTUM" -> encryptPostQuantum()
        }
    }

    private fun encryptPreQuantum() {
        val log = DemoLog()
        try {
            val hpke = CryptoVaultHPKE.create()
            val key = hpke.generateKey(HPKESuite.X25519)
            log.add("generateKey()", key.publicKeyBytes.base64())

            // The server's challenge goes into info, so only this request opens the payload.
            val challenge = ChallengeStore().issue(USER)
            val info = HpkeContract.info(ExampleLabels.HPKE_REQUEST, USER, challenge.value)
            val payload = hpke.encrypt(key.publicKeyBytes, DATA, info, HPKESuite.X25519)
            log.add("encrypt()", "${payload.size} bytes")
            log.add("decrypt()", String(hpke.decrypt(key, payload, info, HPKESuite.X25519)))

            payload[payload.lastIndex] = (payload.last() + 1).toByte()
            log.add("decrypt() after changing a byte", "expect INTEGRITY_CHECK_FAILED")
            hpke.decrypt(key, payload, info, HPKESuite.X25519)
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("HPKE X25519", log)
    }

    private fun encryptPostQuantum() {
        val log = DemoLog()
        try {
            val hpke = CryptoVaultHPKE.create()
            if (!hpke.isSupported(HPKESuite.X_WING)) {
                log.add("not supported", "Needs Android 17, or Android 12+ with SDK extension 22.")
            } else {
                val key = hpke.generateKey(HPKESuite.X_WING)
                log.add("generateKey()", key.publicKeyBytes.base64())

                // The server's challenge goes into info, so only this request opens the payload.
                val challenge = ChallengeStore().issue(USER)
                val info = HpkeContract.info(ExampleLabels.HPKE_REQUEST, USER, challenge.value)
                val payload = hpke.encrypt(key.publicKeyBytes, DATA, info, HPKESuite.X_WING)
                log.add("encrypt()", "${payload.size} bytes")
                log.add("decrypt()", String(hpke.decrypt(key, payload, info, HPKESuite.X_WING)))

                payload[payload.lastIndex] = (payload.last() + 1).toByte()
                log.add("decrypt() after changing a byte", "expect INTEGRITY_CHECK_FAILED")
                hpke.decrypt(key, payload, info, HPKESuite.X_WING)
            }
        } catch (e: CryptoVaultException) {
            log.add("error code", e.code.name)
        }
        show("HPKE X-Wing", log)
    }

    private companion object {
        const val USER = "user-42"
        val DATA = "Transfer 10 to account 42".toByteArray()
    }
}
