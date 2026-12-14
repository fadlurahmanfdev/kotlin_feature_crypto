package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.X25519ExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported

class X25519ExampleActivity : AlgorithmExampleActivity() {

    private val runner = X25519ExampleRunner()

    override val toolbarTitle: String = "X25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Key agreement",
            desc = "Alice and Bob agree on a key with software X25519, then use AES-GCM.",
            enum = "X25519_AGREEMENT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Key agreement (Keystore)",
            desc = "The same, with private keys that stay inside Android Keystore. API 33+.",
            enum = "X25519_KEYSTORE_AGREEMENT",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "X25519_AGREEMENT" -> runner.runKeyAgreement()
            "X25519_KEYSTORE_AGREEMENT" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runner.runKeyStoreKeyAgreement()
            } else {
                unsupported("X25519 Keystore agreement", "Android 13")
            }
            else -> return
        }
        showResult(result)
    }
}
