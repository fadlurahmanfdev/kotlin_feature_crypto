package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.runner.HpkeExampleRunner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** The raw HPKE examples: what opens, and that every failure is refused. */
class HpkeExampleRunnerTest {
    private val runner = HpkeExampleRunner()

    private fun ExampleResult.value(label: String): String =
        lines.firstOrNull { it.label == label }?.value ?: error("no line '$label' in: ${lines.map { it.label }}")

    @Test
    fun bound_to_request_opens_with_the_same_request() {
        assertEquals("Passw0rd!Sus4hB9t", runner.runBoundToRequest().value("same request"))
    }

    @Test
    fun failures_give_one_error_and_bad_keys_are_refused() {
        val result = runner.runFailures()
        val opening = listOf("wrong info", "wrong recipient key", "changed byte", "short payload").map { result.value(it) }
        assertEquals(1, opening.distinct().size)
        assertNotEquals("no error", opening.first())
        assertEquals("true", result.value("same error for all"))
        listOf("public key of wrong size", "public key of small order").forEach {
            assertNotEquals(it, "no error", result.value(it))
            assertNotEquals(it, opening.first(), result.value(it))
        }
    }
}
