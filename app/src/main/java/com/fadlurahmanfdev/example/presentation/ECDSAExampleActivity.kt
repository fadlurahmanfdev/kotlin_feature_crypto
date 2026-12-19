package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.EcdsaExampleRunner

class ECDSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = EcdsaExampleRunner()

    override val toolbarTitle: String = "ECDSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Sign and verify message",
            desc = "Generate a P-256 key pair, sign a message with a context, and verify the 64-byte signature.",
            enum = "ECDSA_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Wrong context and changed data",
            desc = "A signature stops being valid when the context, the data or a signature byte changes.",
            enum = "ECDSA_TAMPER",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Sign and verify (Keystore)",
            desc = "Generate a P-256 signing key inside Android Keystore, sign, and verify with both vaults.",
            enum = "ECDSA_KEYSTORE_SIGN_VERIFY",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ECDSA_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ECDSA_TAMPER" -> runner.runTamperChecks()
            "ECDSA_KEYSTORE_SIGN_VERIFY" -> runner.runKeyStoreSignAndVerify(this)
            else -> return
        }
        showResult(result)
    }
}
