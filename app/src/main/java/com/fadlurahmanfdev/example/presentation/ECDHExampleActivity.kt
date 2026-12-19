package com.fadlurahmanfdev.example.presentation

import android.os.Build
import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.EcdhExampleRunner
import com.fadlurahmanfdev.example.domain.runner.unsupported

class ECDHExampleActivity : AlgorithmExampleActivity() {

    private val runner = EcdhExampleRunner()

    override val toolbarTitle: String = "ECDH Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "ECDH key exchange",
            desc = "Alice and Bob derive the same AES key via ECDH and HKDF, then use AES-GCM.",
            enum = "ECDH_KEY_EXCHANGE",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_ec,
            title = "ECDH key exchange (Keystore)",
            desc = "The device key stays in Android Keystore, then HKDF and AES-GCM. API 31+.",
            enum = "ECDH_KEY_EXCHANGE_VIA_KEYSTORE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "ECDH_KEY_EXCHANGE" -> runner.runKeyExchange()
            "ECDH_KEY_EXCHANGE_VIA_KEYSTORE" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runner.runKeyExchangeViaKeyStore(this)
            } else {
                unsupported("ECDH Keystore exchange", "Android 12")
            }
            else -> return
        }
        showResult(result)
    }
}
