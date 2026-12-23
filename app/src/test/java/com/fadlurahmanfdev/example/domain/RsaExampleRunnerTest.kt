package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.domain.runner.RsaExampleRunner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

/** The raw RSA-OAEP examples: the size limit, and that every failure to decrypt gives one error. */
class RsaExampleRunnerTest {
    @Test
    fun limits_and_failures() {
        val lines = RsaExampleRunner().runLimitsAndFailures().lines.associate { it.label to it.value }
        val decrypting = listOf("wrong key", "changed byte", "short input").map { lines.getValue(it) }
        assertEquals(1, decrypting.distinct().size)
        assertNotEquals("no error", decrypting.first())
        assertEquals("true", lines.getValue("same error for all"))
        assertNotEquals("no error", lines.getValue("191 bytes to encrypt"))
        assertNotEquals(decrypting.first(), lines.getValue("191 bytes to encrypt"))
    }
}
