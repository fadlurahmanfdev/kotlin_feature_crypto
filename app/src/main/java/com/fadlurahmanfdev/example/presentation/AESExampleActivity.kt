package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.AesExampleRunner

class AESExampleActivity : AlgorithmExampleActivity() {

    private val runner = AesExampleRunner()

    override val toolbarTitle: String = "AES Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Android Keystore AES-GCM",
            desc = "Key stored in Android Keystore, nonce made for you, context bound with aad",
            enum = "KEYSTORE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Software AES-GCM",
            desc = "Key held in memory, nonce made for you, context bound with aad",
            enum = "SOFTWARE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Payload layout",
            desc = "Version, nonce, cipher text and tag of one payload",
            enum = "PAYLOAD_LAYOUT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Failures look the same",
            desc = "Wrong aad, wrong key, changed byte and short payload give one error",
            enum = "FAILURES",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "KEYSTORE_GCM" -> runner.runKeystore()
            "SOFTWARE_GCM" -> runner.runSoftware()
            "PAYLOAD_LAYOUT" -> runner.runPayloadLayout()
            "FAILURES" -> runner.runFailures()
            else -> return
        }
        showResult(result)
    }
}
