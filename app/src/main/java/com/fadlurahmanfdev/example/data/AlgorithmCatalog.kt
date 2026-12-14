package com.fadlurahmanfdev.example.data

import com.fadlurahmanfdev.example.R
import com.fadlurahmanfdev.example.presentation.AESExampleActivity
import com.fadlurahmanfdev.example.presentation.ECExampleActivity
import com.fadlurahmanfdev.example.presentation.ED25519ExampleActivity
import com.fadlurahmanfdev.example.presentation.HPKEExampleActivity
import com.fadlurahmanfdev.example.presentation.RSAExampleActivity
import com.fadlurahmanfdev.example.presentation.X25519ExampleActivity

enum class AlgorithmCatalog(
    val title: String,
    val subtitle: String,
    val iconRes: Int,
    val activityClass: Class<*>,
) {
    AES(
        title = "AES",
        subtitle = "Symmetric encryption with CBC and GCM block modes",
        iconRes = R.drawable.ic_algorithm_aes,
        activityClass = AESExampleActivity::class.java,
    ),
    RSA(
        title = "RSA",
        subtitle = "Asymmetric encryption, signing, and Android Keystore",
        iconRes = R.drawable.ic_algorithm_rsa,
        activityClass = RSAExampleActivity::class.java,
    ),
    EC(
        title = "Elliptic Curve (EC)",
        subtitle = "ECDH key exchange, ECDSA signing, and ECIES encryption",
        iconRes = R.drawable.ic_algorithm_ec,
        activityClass = ECExampleActivity::class.java,
    ),
    ED25519(
        title = "ED25519",
        subtitle = "Signatures with software and Keystore keys",
        iconRes = R.drawable.ic_algorithm_ed25519,
        activityClass = ED25519ExampleActivity::class.java,
    ),
    X25519(
        title = "X25519",
        subtitle = "Key agreement with software and Keystore keys",
        iconRes = R.drawable.ic_algorithm_x25519,
        activityClass = X25519ExampleActivity::class.java,
    ),
    HPKE(
        title = "HPKE",
        subtitle = "Encrypt to a public key with X25519 or X-Wing",
        iconRes = R.drawable.ic_algorithm_hpke,
        activityClass = HPKEExampleActivity::class.java,
    ),
}
