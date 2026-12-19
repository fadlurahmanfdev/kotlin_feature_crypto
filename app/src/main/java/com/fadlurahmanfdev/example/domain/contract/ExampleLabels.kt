package com.fadlurahmanfdev.example.domain.contract

/**
 * Flow labels of the sample app, in the form `<app>/v<version>/<flow>`.
 *
 * Use a different label for every flow, so a signature, key or payload made for one flow is useless in another.
 * Your app picks its own names. Crypto Vault never adds a label.
 */
object ExampleLabels {
    private const val APP = "com.fadlurahmanfdev.example"

    /** The label of [flow], for example `com.fadlurahmanfdev.example/v1/login`. */
    fun flow(flow: String): String = "$APP/v1/$flow"

    val ENROLL = flow("enroll")
    val LOGIN = flow("login")
    val TRANSFER = flow("transfer")
    val NOTE = flow("note")
    val SESSION = flow("session")
    val KEY_TRANSPORT = flow("key-transport")
    val HPKE_REQUEST = flow("hpke-request")
}

/** Lower-case hex of these bytes. Used for map keys and for display. */
fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
