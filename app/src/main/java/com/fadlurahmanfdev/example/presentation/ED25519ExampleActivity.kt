package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.Ed25519ExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported

class ED25519ExampleActivity : AlgorithmExampleActivity() {

    private val runner = Ed25519ExampleRunner()
    private val bestPractice = SigningBestPracticeRunner(SignatureScheme.ed25519())

    override val toolbarTitle: String = "ED25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Sign and verify message",
            desc = "Raw call: generate an ED25519 key pair, sign the bytes you pass, and verify the 64-byte signature.",
            enum = "ED25519_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Changed data",
            desc = "A signature stops being valid when the data or a signature byte changes.",
            enum = "ED25519_TAMPER",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Flow: Sign and verify (Keystore)",
            desc = "Generate an Ed25519 key inside Android Keystore, sign, and verify with both vaults. API 33+.",
            enum = "ED25519_KEYSTORE_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Best practice: signed challenge",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry, other label and revoked keys are rejected.",
            enum = "ED25519_BEST_PRACTICE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ED25519_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ED25519_TAMPER" -> runner.runTamperChecks()
            "ED25519_BEST_PRACTICE" -> bestPractice.run()
            "ED25519_KEYSTORE_SIGN_VERIFY" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runner.runKeyStoreSignAndVerify()
            } else {
                unsupported("ED25519 Keystore sign and verify", "Android 13")
            }
            else -> return
        }
        showResult(result)
    }
}
