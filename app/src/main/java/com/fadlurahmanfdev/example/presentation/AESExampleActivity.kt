package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.AesBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.AesExampleRunner

class AESExampleActivity : AlgorithmExampleActivity() {

    private val runner = AesExampleRunner()
    private val bestPractice = AesBestPracticeRunner()

    override val toolbarTitle: String = "AES Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Flow: Android Keystore AES-GCM",
            desc = "Key stored in Android Keystore, nonce made for you, context bound with aad",
            enum = "KEYSTORE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Software AES-GCM",
            desc = "Key held in memory, nonce made for you, context bound with aad",
            enum = "SOFTWARE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Payload layout",
            desc = "Version, nonce, cipher text and tag of one payload",
            enum = "PAYLOAD_LAYOUT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Failures look the same",
            desc = "Wrong aad, wrong key, changed byte and short payload give one error",
            enum = "FAILURES",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: one message",
            desc = "Version, key ID and aad (flow, key, record) around the raw call. Wrong record, flow, key or byte are all rejected.",
            enum = "AES_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_aes,
            title = "Best practice: big data in chunks",
            desc = "Chunk index and final flag in the aad. A dropped, reordered or repeated chunk is rejected.",
            enum = "AES_BEST_PRACTICE_CHUNKS",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "KEYSTORE_GCM" -> runner.runKeystore()
            "SOFTWARE_GCM" -> runner.runSoftware()
            "PAYLOAD_LAYOUT" -> runner.runPayloadLayout()
            "FAILURES" -> runner.runFailures()
            "AES_BEST_PRACTICE" -> bestPractice.runMessage()
            "AES_BEST_PRACTICE_CHUNKS" -> bestPractice.runChunks()
            else -> return
        }
        showResult(result)
    }
}
