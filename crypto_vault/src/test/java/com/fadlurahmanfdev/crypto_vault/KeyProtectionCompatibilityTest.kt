package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import org.junit.Assert.assertEquals
import org.junit.Test

/** Code compiled against 4.0.0 calls these signatures. Removing one is a breaking change. */
class KeyProtectionCompatibilityTest {
    private val type = KeyProtection::class.java
    private val boolean = Boolean::class.javaPrimitiveType!!
    private val integer = Int::class.javaObjectType
    private val old = arrayOf<Class<*>>(boolean, integer, boolean)

    @Test
    fun `the 4-0-0 constructor and copy are still there`() {
        val value = type.getConstructor(*old).newInstance(true, 30, true)
        assertEquals(KeyProtection(true, 30, true), value)

        val changed = value.copy(invalidatedByBiometricEnrollment = false)
        val copy = type.getMethod("copy", *old).invoke(changed, false, 10, false)
        assertEquals(KeyProtection(false, 10, false, invalidatedByBiometricEnrollment = false), copy)
    }

    @Test
    fun `the 4-0-0 default-argument signatures are still there`() {
        val mask = Int::class.javaPrimitiveType!!
        val marker = Class.forName("kotlin.jvm.internal.DefaultConstructorMarker")
        type.getConstructor(*old, mask, marker)
        type.getMethod("copy\$default", type, *old, mask, Any::class.java)
    }
}
