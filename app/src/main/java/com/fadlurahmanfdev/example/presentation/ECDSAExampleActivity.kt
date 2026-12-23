package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.EcdsaDerBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.EcdsaExampleRunner

class ECDSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = EcdsaExampleRunner()
    private val bestPractice = SigningBestPracticeRunner(SignatureScheme.ecdsa())
    private val derBestPractice = EcdsaDerBestPracticeRunner()

    override val toolbarTitle: String = "ECDSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Sign and verify message",
            desc = "Raw call: generate a P-256 key pair, sign the bytes you pass, and verify the 64-byte signature.",
            enum = "ECDSA_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Changed data",
            desc = "A signature stops being valid when the data or a signature byte changes.",
            enum = "ECDSA_TAMPER",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: Sign and verify (Keystore)",
            desc = "Generate a P-256 signing key inside Android Keystore, sign, and verify with both vaults.",
            enum = "ECDSA_KEYSTORE_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: signed challenge",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry, other label and revoked keys are rejected.",
            enum = "ECDSA_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: DER signature for a server",
            desc = "The library gives raw r|s. Your protocol may need DER: convert it in your app, with strict checks, and verify with plain Java.",
            enum = "ECDSA_DER_BEST_PRACTICE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ECDSA_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ECDSA_TAMPER" -> runner.runTamperChecks()
            "ECDSA_BEST_PRACTICE" -> bestPractice.run()
            "ECDSA_DER_BEST_PRACTICE" -> derBestPractice.run()
            "ECDSA_KEYSTORE_SIGN_VERIFY" -> runner.runKeyStoreSignAndVerify(this)
            else -> return
        }
        showResult(result)
    }
}
