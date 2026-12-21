package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.AgreementCurve
import com.fadlurahmanfdev.example.domain.runner.KeyAgreementBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.P256ExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported

class P256ExampleActivity : AlgorithmExampleActivity() {

    private val runner = P256ExampleRunner()
    private val bestPractice = KeyAgreementBestPracticeRunner(AgreementCurve.p256())

    override val toolbarTitle: String = "P-256 ECDH Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: ECDH key exchange",
            desc = "Raw call: Alice and Bob derive the same AES key via ECDH and HKDF with an info you pass.",
            enum = "P256_KEY_EXCHANGE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: public key from the private key",
            desc = "Keep only the private key, and get the public key back with derivePublicKey.",
            enum = "P256_DERIVE_PUBLIC_KEY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Flow: ECDH key exchange (Keystore)",
            desc = "The device key stays in Android Keystore, then HKDF and AES-GCM. API 31+.",
            enum = "P256_KEY_EXCHANGE_VIA_KEYSTORE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "Best practice: one-shot exchange",
            desc = "Challenge, fresh keys, canonical public keys in info, one key per direction, confirmation message. Swapped roles or salt, replay and expiry are rejected.",
            enum = "P256_BEST_PRACTICE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "P256_KEY_EXCHANGE" -> runner.runKeyExchange()
            "P256_DERIVE_PUBLIC_KEY" -> runner.runDerivePublicKey()
            "P256_BEST_PRACTICE" -> bestPractice.run()
            "P256_KEY_EXCHANGE_VIA_KEYSTORE" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runner.runKeyExchangeViaKeyStore(this)
            } else {
                unsupported("ECDH Keystore exchange", "Android 12")
            }
            else -> return
        }
        showResult(result)
    }
}
