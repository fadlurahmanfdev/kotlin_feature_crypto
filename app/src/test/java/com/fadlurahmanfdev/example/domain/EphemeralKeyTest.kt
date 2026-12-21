package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.domain.contract.withEphemeralKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EphemeralKeyTest {
    private val keys = mutableSetOf<String>()

    private fun <T> run(block: (String, Int) -> T): T =
        withEphemeralKey({ keys += it; 1 }, { keys -= it }, block)

    @Test
    fun the_key_exists_inside_the_block_and_is_deleted_after() {
        val result = run { alias, generated ->
            assertTrue(alias in keys)
            generated + 1
        }
        assertEquals(2, result)
        assertTrue(keys.isEmpty())
    }

    @Test
    fun the_key_is_deleted_when_the_block_throws() {
        val failure = assertThrows(IllegalStateException::class.java) { run<Unit> { _, _ -> error("own error") } }
        assertEquals("own error", failure.message)
        assertTrue(keys.isEmpty())
    }
}
