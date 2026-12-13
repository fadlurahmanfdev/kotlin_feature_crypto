package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.crypto_vault.model.AESMode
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
            desc = "Key stored in Android Keystore, GCM with a generated IV",
            enum = "KEYSTORE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Android Keystore AES-CBC",
            desc = "Key stored in Android Keystore, CBC and PKCS7 with a generated IV",
            enum = "KEYSTORE_CBC",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Software AES-GCM",
            desc = "Key held in memory, GCM with a generated IV",
            enum = "SOFTWARE_GCM",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Software AES-CBC",
            desc = "Key held in memory, CBC and PKCS7 with a generated IV",
            enum = "SOFTWARE_CBC",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "KEYSTORE_GCM" -> runner.runKeystore(AESMode.GCM)
            "KEYSTORE_CBC" -> runner.runKeystore(AESMode.CBC)
            "SOFTWARE_GCM" -> runner.runSoftware(AESMode.GCM)
            "SOFTWARE_CBC" -> runner.runSoftware(AESMode.CBC)
            else -> return
        }
        showResult(result)
    }
}
