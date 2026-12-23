package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.RsaBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.RsaExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported
import kotlin.concurrent.thread

class RSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = RsaExampleRunner()
    private val oaepBestPractice = RsaBestPracticeRunner()
    private val pssBestPractice = SigningBestPracticeRunner(SignatureScheme.rsaPss())

    override val toolbarTitle: String = "RSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Encrypt and decrypt (OAEP)",
            desc = "Raw calls: encrypt a short message with a public key and decrypt it with the private key.",
            enum = "RSA_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Limits and failures (OAEP)",
            desc = "The most OAEP can encrypt. Wrong key, changed byte and short input give one error.",
            enum = "RSA_OAEP_LIMITS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Flow: Sign and verify (PSS)",
            desc = "Raw call: sign the bytes you pass with RSA-PSS, then check what a changed message does.",
            enum = "RSA_PSS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Flow: Decrypt with Keystore key (OAEP)",
            desc = "Create a decryption key in Android Keystore and decrypt what the software vault encrypted. API 35+.",
            enum = "RSA_KEYSTORE_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Flow: Sign with Keystore key (PSS)",
            desc = "Create a signing key in Android Keystore and verify its signature with both vaults.",
            enum = "RSA_KEYSTORE_PSS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Best practice: send data to a public key",
            desc = "A fresh AES key per message wrapped with OAEP, version and key ID, aad. A wrong key, record or byte is rejected.",
            enum = "RSA_OAEP_BEST_PRACTICE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Best practice: signed challenge (PSS)",
            desc = "Enroll with proof of possession, sign label, key ID, challenge and content. Replay, expiry and revoked keys are rejected.",
            enum = "RSA_PSS_BEST_PRACTICE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val run: () -> ExampleResult = when (item.enum) {
            "RSA_OAEP" -> runner::runEncryptDecrypt
            "RSA_OAEP_LIMITS" -> runner::runLimitsAndFailures
            "RSA_PSS" -> runner::runSignVerify
            "RSA_OAEP_BEST_PRACTICE" -> oaepBestPractice::run
            "RSA_PSS_BEST_PRACTICE" -> pssBestPractice::run
            "RSA_KEYSTORE_OAEP" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                { runner.runKeystoreEncryptDecrypt(applicationContext) }
            } else {
                { unsupported("RSA-OAEP Keystore decrypt", "Android 15") }
            }
            "RSA_KEYSTORE_PSS" -> { { runner.runKeystoreSignVerify(applicationContext) } }
            else -> return
        }
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread { val result = run(); runOnUiThread { showResult(result) } }
    }
}
