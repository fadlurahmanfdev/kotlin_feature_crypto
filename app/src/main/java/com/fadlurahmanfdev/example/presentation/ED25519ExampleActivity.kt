package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.Ed25519ExampleRunner

class ED25519ExampleActivity : AlgorithmExampleActivity() {

    private val runner = Ed25519ExampleRunner()

    override val toolbarTitle: String = "ED25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Sign and verify message",
            desc = "Generate an ED25519 key pair, sign a message, and verify the signature.",
            enum = "ED25519_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "Sign and verify (Keystore)",
            desc = "Generate an Ed25519 key inside Android Keystore, sign, and verify. API 33+.",
            enum = "ED25519_KEYSTORE_SIGN_VERIFY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ed25519,
            title = "X25519 key agreement (Keystore)",
            desc = "Alice and Bob agree on a secret with X25519, then HKDF and AES-GCM. API 33+.",
            enum = "X25519_KEYSTORE_AGREEMENT",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ED25519_SIGN_VERIFY" -> runner.runSignAndVerify()
            "ED25519_KEYSTORE_SIGN_VERIFY" -> runner.runKeyStoreSignAndVerify()
            "X25519_KEYSTORE_AGREEMENT" -> runner.runX25519KeyAgreement()
            else -> return
        }
        showResult(result)
    }
}
