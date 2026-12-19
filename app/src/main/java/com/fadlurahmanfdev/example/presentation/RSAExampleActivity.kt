package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.RsaExampleRunner
import kotlin.concurrent.thread

class RSAExampleActivity : AlgorithmExampleActivity() {

    private val runner = RsaExampleRunner()

    override val toolbarTitle: String = "RSA Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Encrypt and decrypt (OAEP)",
            desc = "Generate a 3072-bit key pair, wrap a fresh AES key with RSA-OAEP, and decrypt the payload.",
            enum = "RSA_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Sign and verify (PSS)",
            desc = "Sign a message with RSA-PSS and a context, then check what a changed message or context does.",
            enum = "RSA_PSS",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_scenario_encrypt,
            title = "Decrypt with Keystore key (OAEP)",
            desc = "Create a decryption key in Android Keystore and open a payload that the software vault made.",
            enum = "RSA_KEYSTORE_OAEP",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_rsa,
            title = "Sign with Keystore key (PSS)",
            desc = "Create a signing key in Android Keystore and verify its signature with both vaults.",
            enum = "RSA_KEYSTORE_PSS",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val run: () -> ExampleResult = when (item.enum) {
            "RSA_OAEP" -> runner::runEncryptDecrypt
            "RSA_PSS" -> runner::runSignVerify
            "RSA_KEYSTORE_OAEP" -> { { runner.runKeystoreEncryptDecrypt(applicationContext) } }
            "RSA_KEYSTORE_PSS" -> { { runner.runKeystoreSignVerify(applicationContext) } }
            else -> return
        }
        // Making an RSA key takes seconds, so it must not run on the main thread.
        thread { val result = run(); runOnUiThread { showResult(result) } }
    }
}
