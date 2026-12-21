package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.AgreementCurve
import com.fadlurahmanfdev.example.domain.runner.KeyAgreementBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.X25519ExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported

class X25519ExampleActivity : AlgorithmExampleActivity() {

    private val runner = X25519ExampleRunner()
    private val bestPractice = KeyAgreementBestPracticeRunner(AgreementCurve.x25519())

    override val toolbarTitle: String = "X25519 Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Flow: X25519 key agreement",
            desc = "Raw call: Alice and Bob derive the same AES key via X25519 and HKDF with an info you pass.",
            enum = "X25519_AGREEMENT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Flow: public key from the private key",
            desc = "Keep only the private key, and get the public key back with derivePublicKey.",
            enum = "X25519_DERIVE_PUBLIC_KEY",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Flow: X25519 key agreement (Keystore)",
            desc = "The device key stays in Android Keystore, then HKDF and AES-GCM. API 33+.",
            enum = "X25519_KEYSTORE_AGREEMENT",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Best practice: one-shot exchange",
            desc = "Challenge, fresh keys, raw public keys in info, one key per direction, confirmation message. Swapped roles or salt, replay and expiry are rejected.",
            enum = "X25519_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_x25519,
            title = "Best practice: one-time Keystore key",
            desc = "The app makes a Keystore key, runs its code and deletes the key (generateKey, deleteKey). API 33+.",
            enum = "X25519_KEYSTORE_EPHEMERAL",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "X25519_AGREEMENT" -> runner.runKeyAgreement()
            "X25519_DERIVE_PUBLIC_KEY" -> runner.runDerivePublicKey()
            "X25519_BEST_PRACTICE" -> bestPractice.run()
            "X25519_KEYSTORE_AGREEMENT" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runner.runKeyStoreKeyAgreement()
            } else {
                unsupported("X25519 Keystore agreement", "Android 13")
            }
            "X25519_KEYSTORE_EPHEMERAL" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                runner.runEphemeralKeyStoreKey()
            } else {
                unsupported("X25519 one-time Keystore key", "Android 13")
            }
            else -> return
        }
        showResult(result)
    }
}
