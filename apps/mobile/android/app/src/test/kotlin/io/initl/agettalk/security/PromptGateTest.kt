package io.initl.agettalk.security

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The [SecurityChannels] prompt glue and the BiometricPrompt code mapping, without Android. */
class PromptGateTest {
    /** The main thread: posted work runs only when [drain] is called. */
    private val queue = ArrayDeque<() -> Unit>()
    private val gate = PromptGate { queue.addLast(it) }
    private val replies = mutableListOf<Result<String>>()

    private fun drain() {
        while (queue.isNotEmpty()) queue.removeFirst()()
    }

    private fun codeOf(block: () -> Unit): String =
        assertThrows(BridgeSecurityException::class.java) { block() }.code

    private fun start(begin: ((Result<String>) -> Unit) -> Unit) =
        gate.start(begin) { replies += it }

    @Test
    fun secondCallWhileOneIsInFlightIsBusy() {
        var done: ((Result<String>) -> Unit)? = null
        start { done = it }
        assertTrue(gate.busy)
        assertEquals(ErrorCodes.BUSY, codeOf { start { error("must not start") } })
        done!!(Result.success("a"))
        assertTrue(replies.isEmpty()) // replied on the main thread only
        drain()
        assertEquals(listOf("a"), replies.map { it.getOrThrow() })
        assertFalse(gate.busy)
        start { it(Result.success("b")) }
        drain()
        assertEquals(2, replies.size)
    }

    @Test
    fun answeredExactlyOnce() {
        var done: ((Result<String>) -> Unit)? = null
        start { done = it }
        done!!(Result.success("a"))
        done!!(Result.failure(BridgeSecurityException(ErrorCodes.APPROVAL_CANCELLED)))
        drain()
        done!!(Result.success("late"))
        drain()
        assertEquals(listOf("a"), replies.map { it.getOrThrow() })
    }

    @Test
    fun aLateOutcomeOfAnEarlierCallDoesNotAnswerTheNextOne() {
        var first: ((Result<String>) -> Unit)? = null
        start { first = it }
        first!!(Result.success("a"))
        drain()
        start { }
        first!!(Result.success("stale"))
        drain()
        assertEquals(listOf("a"), replies.map { it.getOrThrow() })
        assertTrue(gate.busy)
    }

    @Test
    fun inFlightIsResetWhenStartThrows() {
        assertEquals(ErrorCodes.INVALID_ARGUMENT, codeOf { start { fail(ErrorCodes.INVALID_ARGUMENT) } })
        assertFalse(gate.busy)
        start { it(Result.success("next")) }
        drain()
        assertEquals(listOf("next"), replies.map { it.getOrThrow() })
    }

    @Test
    fun anOutcomeFollowedByAThrowIsOneReply() {
        // begin answers, then throws: the thrown error is the reply, the posted outcome is dropped.
        assertEquals(ErrorCodes.INTERNAL, codeOf {
            start {
                it(Result.success("a"))
                fail(ErrorCodes.INTERNAL)
            }
        })
        drain()
        assertTrue(replies.isEmpty())
        assertFalse(gate.busy)
    }

    @Test
    fun anOutcomeAlreadyRepliedSwallowsALaterThrow() {
        // With a synchronous main thread the outcome is replied before begin throws.
        val sync = PromptGate { it() }
        var count = 0
        sync.start<String>({
            it(Result.success("a"))
            error("after the reply")
        }) { count++ }
        assertEquals(1, count)
        assertFalse(sync.busy)
    }

    @Test
    fun disposeCancelsTheCallInFlight() {
        var done: ((Result<String>) -> Unit)? = null
        start { done = it }
        gate.dispose()
        assertFalse(gate.busy)
        // The prompt's cancel callback arrives after shutdown: nothing is replied.
        done!!(Result.failure(BridgeSecurityException(ErrorCodes.APPROVAL_CANCELLED)))
        drain()
        assertTrue(replies.isEmpty())
        assertEquals(ErrorCodes.INTERNAL, codeOf { start { error("must not start") } })
    }

    @Test
    fun authErrorCodesMapToTheContract() {
        val cases = mapOf(
            BiometricPrompt.BIOMETRIC_ERROR_CANCELED to ErrorCodes.APPROVAL_CANCELLED,
            BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED to ErrorCodes.APPROVAL_CANCELLED,
            BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT to ErrorCodes.APPROVAL_CANCELLED,
            BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT to ErrorCodes.APPROVAL_LOCKED_OUT,
            BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT to ErrorCodes.APPROVAL_LOCKED_OUT,
            BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS to ErrorCodes.APPROVAL_NO_CREDENTIAL,
            BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT to ErrorCodes.APPROVAL_NO_CREDENTIAL,
            BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL to ErrorCodes.APPROVAL_NO_CREDENTIAL,
            BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE to ErrorCodes.INTERNAL,
            BiometricPrompt.BIOMETRIC_ERROR_UNABLE_TO_PROCESS to ErrorCodes.INTERNAL,
            BiometricPrompt.BIOMETRIC_ERROR_VENDOR to ErrorCodes.INTERNAL,
            -12345 to ErrorCodes.INTERNAL,
        )
        for ((platform, contract) in cases) {
            assertEquals("$platform", contract, PromptCodes.authErrorCode(platform))
        }
    }

    @Test
    fun anyCanAuthenticateFailureIsNoCredential() {
        assertNull(PromptCodes.credentialCode(BiometricManager.BIOMETRIC_SUCCESS))
        for (status in listOf(
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED,
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED,
            -7,
        )) {
            assertEquals("$status", ErrorCodes.APPROVAL_NO_CREDENTIAL, PromptCodes.credentialCode(status))
        }
    }

    @Test
    fun aNonMatchingBiometricLetsTheUserRetry() {
        val answers = mutableListOf<String?>()
        val answer = PromptAnswer { answers += it }
        answer.failed()
        answer.failed()
        assertTrue(answers.isEmpty())
        answer.succeeded()
        answer.error(BiometricPrompt.BIOMETRIC_ERROR_CANCELED)
        answer.negativeButton()
        assertEquals(listOf<String?>(null), answers)
    }

    @Test
    fun negativeButtonAndErrorsAnswerOnce() {
        val answers = mutableListOf<String?>()
        PromptAnswer { answers += it }.apply {
            failed()
            negativeButton()
            succeeded()
        }
        PromptAnswer { answers += it }.apply {
            error(BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT)
            succeeded()
        }
        assertEquals(listOf(ErrorCodes.APPROVAL_CANCELLED, ErrorCodes.APPROVAL_LOCKED_OUT), answers)
    }
}
