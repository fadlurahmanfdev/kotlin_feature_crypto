package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.HpkeExampleRunner

class HPKEExampleActivity : AlgorithmExampleActivity() {

    private val runner = HpkeExampleRunner()

    override val toolbarTitle: String = "HPKE Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Encrypt with X25519",
            desc = "RFC 9180 HPKE to a recipient's public key. Works on every supported version.",
            enum = "HPKE_X25519",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Encrypt with X-Wing",
            desc = "Post-quantum hybrid. Android 17, or Android 12+ with SDK extension 22.",
            enum = "HPKE_X_WING",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "HPKE_X25519" -> runner.runX25519()
            "HPKE_X_WING" -> runner.runXWing()
            else -> return
        }
        showResult(result)
    }
}
