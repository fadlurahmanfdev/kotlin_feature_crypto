package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.runner.AesBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.AgreementCurve
import com.fadlurahmanfdev.example.domain.runner.HpkeBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.KeyAgreementBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.RsaBestPracticeRunner
import com.fadlurahmanfdev.example.domain.runner.SignatureScheme
import com.fadlurahmanfdev.example.domain.runner.SigningBestPracticeRunner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runs each best-practice example and checks what it reports: what must work works, and every failure case is
 * rejected. No Android classes are needed.
 */
class BestPracticeRunnersTest {
    private fun ExampleResult.value(label: String): String =
        lines.firstOrNull { it.label == label }?.value ?: error("no line '$label' in: ${lines.map { it.label }}")

    private fun ExampleResult.assertNoError() =
        assertTrue("scenario failed: $lines", lines.none { it.label == "error code" })

    private fun signing(scheme: SignatureScheme) {
        val result = SigningBestPracticeRunner(scheme).run()
        result.assertNoError()
        assertEquals("accepted", result.value("enroll key (proof of possession)"))
        assertEquals("accepted", result.value("login: signed challenge"))
        assertEquals("accepted", result.value("own signature checked before sending"))
        assertEquals("accepted", result.value("challenge used once"))
        assertEquals("accepted", result.value("payload: message ID and timestamp"))
        listOf(
            "other label (transfer, not login)", "changed content", "same challenge used again", "signature too short",
            "unknown version", "unknown key ID", "challenge expired", "payload: same message ID again",
            "payload: old timestamp", "key revoked, then login",
        ).forEach { assertEquals(it, "rejected", result.value(it)) }
    }

    @Test
    fun ed25519_best_practice() = signing(SignatureScheme.ed25519())

    @Test
    fun ecdsa_best_practice() = signing(SignatureScheme.ecdsa())

    @Test
    fun rsa_pss_best_practice() = signing(SignatureScheme.rsaPss())

    @Test
    fun aes_best_practice() {
        val message = AesBestPracticeRunner().runMessage()
        message.assertNoError()
        assertEquals("Passw0rd!", message.value("opened"))
        listOf("wrong record ID", "other flow label", "other key ID", "wrong key", "unknown version", "short payload", "changed byte")
            .forEach { assertEquals(it, "rejected", message.value(it)) }

        val chunks = AesBestPracticeRunner().runChunks()
        chunks.assertNoError()
        assertEquals("accepted", chunks.value("all chunks"))
        listOf("last chunk dropped", "chunks reordered", "chunk repeated").forEach { assertEquals(it, "rejected", chunks.value(it)) }
    }

    private fun assertKeyAgreementBestPractice(curve: AgreementCurve) {
        val result = KeyAgreementBestPracticeRunner(curve).run()
        result.assertNoError()
        assertEquals("Passw0rd!", result.value("recipient opened the message"))
        assertEquals("true", result.value("sender-to-recipient keys match"))
        assertEquals("true", result.value("directions use different keys"))
        assertEquals("ok", result.value("sender opened the confirmation"))
        listOf("other salt on one side", "wrong direction key", "changed byte", "other identifier", "challenge used again", "challenge expired")
            .forEach { assertEquals(it, "rejected", result.value(it)) }
    }

    @Test
    fun p256_best_practice() = assertKeyAgreementBestPractice(AgreementCurve.p256())

    @Test
    fun x25519_best_practice() = assertKeyAgreementBestPractice(AgreementCurve.x25519())

    @Test
    fun rsa_oaep_best_practice() {
        val result = RsaBestPracticeRunner().run()
        result.assertNoError()
        assertEquals("Passw0rd!", result.value("opened"))
        assertEquals("true", result.value("two messages, two wrapped keys"))
        listOf(
            "other private key", "other record ID", "other key ID", "unknown version", "changed byte in wrapped key",
            "changed byte in AES part", "wrapped key too short", "wrapped key is not 32 bytes",
        ).forEach { assertEquals(it, "rejected", result.value(it)) }
    }

    @Test
    fun hpke_best_practice() {
        val result = HpkeBestPracticeRunner().run()
        result.assertNoError()
        assertEquals("Passw0rd!", result.value("recipient opened"))
        assertEquals("true", result.value("recipient key deleted after use"))
        listOf("challenge used again", "other identifier", "changed byte", "unknown version", "challenge expired")
            .forEach { assertEquals(it, "rejected", result.value(it)) }
    }
}
