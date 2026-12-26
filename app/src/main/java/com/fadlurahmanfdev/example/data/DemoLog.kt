package com.fadlurahmanfdev.example.data

import android.util.Base64

internal fun ByteArray.base64(): String = Base64.encodeToString(this, Base64.NO_WRAP)

/** What the recipient says. It is the same word for every kind of failure, on purpose. */
internal fun Boolean.verdict(): String = if (this) "accepted" else "rejected"

/** The lines an example shows, added one step at a time. */
class DemoLog {
    val lines = mutableListOf<ResultLine>()

    fun add(label: String, value: Any) {
        lines += ResultLine(label, value.toString())
    }
}
