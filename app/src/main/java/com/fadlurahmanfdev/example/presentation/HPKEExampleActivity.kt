package com.fadlurahmanfdev.example.presentation

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.data.FeatureModel
import com.fadlurahmanfdev.example.domain.runner.HpkeBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.HpkeExampleRunner

class HPKEExampleActivity : AlgorithmExampleActivity() {

    private val runner = HpkeExampleRunner()
    private val bestPractice = HpkeBestPracticeRunner()

    override val toolbarTitle: String = "HPKE Examples"

    override val features: List<FeatureModel> = listOf(
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Flow: Encrypt with X25519",
            desc = "RFC 9180 HPKE to a recipient's public key. Works on every supported version.",
            enum = "HPKE_X25519",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Flow: Bound to a request",
            desc = "The challenge and user are part of info. Only the same request opens it.",
            enum = "HPKE_BOUND_TO_REQUEST",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Flow: Failures look the same",
            desc = "Wrong info, wrong key, changed byte and short payload give one error. A bad public key is refused.",
            enum = "HPKE_FAILURES",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Flow: Encrypt with X-Wing",
            desc = "Post-quantum hybrid. Android 17, or Android 12+ with SDK extension 22.",
            enum = "HPKE_X_WING",
        ),
        FeatureModel(
            featureIcon = R.drawable.ic_algorithm_hpke,
            title = "Best practice: challenge and key per request",
            desc = "The recipient issues a single-use challenge and a key pair. Replay, other user, expiry and a changed byte are rejected.",
            enum = "HPKE_BEST_PRACTICE",
        ),
    )

    override fun onClicked(item: FeatureModel) {
        val result = when (item.enum) {
            "HPKE_X25519" -> runner.runX25519()
            "HPKE_BEST_PRACTICE" -> bestPractice.run()
            "HPKE_BOUND_TO_REQUEST" -> runner.runBoundToRequest()
            "HPKE_FAILURES" -> runner.runFailures()
            "HPKE_X_WING" -> runner.runXWing()
            else -> return
        }
        showResult(result)
    }
}
