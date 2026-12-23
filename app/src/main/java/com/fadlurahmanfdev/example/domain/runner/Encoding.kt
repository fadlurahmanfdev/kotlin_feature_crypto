package com.fadlurahmanfdev.example.domain.runner

import android.util.Base64
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

internal fun ByteArray.base64(): String = Base64.encodeToString(this, Base64.NO_WRAP)

/** The lines an example shows, added one step at a time. */
internal class DemoLog {
    val lines = mutableListOf<ResultLine>()

    fun add(label: String, value: Any) {
        lines += ResultLine(label, value.toString())
    }
}

/** Runs a scenario and shows a vault failure as its result. */
internal fun scenario(title: String, lines: () -> List<ResultLine>): ExampleResult {
    val result = try {
        lines()
    } catch (e: CryptoVaultException) {
        listOf(ResultLine("error code", e.code.name), ResultLine("message", e.message.orEmpty()))
    }
    return ExampleResult(scenarioTitle = title, lines = result)
}

/** Shown instead of a scenario that this Android version cannot run. */
internal fun unsupported(title: String, androidVersion: String): ExampleResult = ExampleResult(
    scenarioTitle = title,
    lines = listOf(ResultLine("not supported", "This scenario needs $androidVersion or newer.")),
)
