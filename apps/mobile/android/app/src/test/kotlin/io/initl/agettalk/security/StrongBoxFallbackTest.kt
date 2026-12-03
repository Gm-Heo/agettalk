package io.initl.agettalk.security

import java.security.InvalidKeyException
import java.security.ProviderException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

/** The decisions only. What real StrongBox hardware does can only be tested on a phone. */
class StrongBoxFallbackTest {
    /** Records calls. [onGenerate], [onSelfTest] and [level] get `strongBox` for each attempt. */
    private class FakeSlot(
        val onGenerate: (Boolean) -> Unit = {},
        val onSelfTest: (Boolean) -> Unit = {},
        val level: (Boolean) -> KeySecurityLevel = { KeySecurityLevel.TRUSTED_ENVIRONMENT },
        val onDelete: () -> Unit = {},
    ) : KeySlot {
        val calls = mutableListOf<String>()
        private var strongBox = false

        override fun generate(strongBox: Boolean) {
            this.strongBox = strongBox
            calls += if (strongBox) "strongbox" else "tee"
            onGenerate(strongBox)
        }

        override fun selfTest() {
            calls += "test"
            onSelfTest(strongBox)
        }

        override fun level() = level(strongBox)

        override fun delete() {
            calls += "delete"
            onDelete()
        }
    }

    private val fellBack = listOf("strongbox", "delete", "tee", "test")
    private val fellBackAfterTest = listOf("strongbox", "test", "delete", "tee", "test")

    private fun codeOf(slot: FakeSlot): String =
        assertThrows(BridgeSecurityException::class.java) { StrongBoxFallback.create(slot) }.code

    @Test
    fun workingStrongBoxIsUsedWithoutASecondAttempt() {
        val slot = FakeSlot(level = { KeySecurityLevel.STRONGBOX })
        StrongBoxFallback.create(slot)
        assertEquals(listOf("strongbox", "test"), slot.calls)
    }

    @Test
    fun keystoreFailuresDeleteTheKeyAndThenTryTheTeeOnce() {
        // StrongBoxUnavailableException is a ProviderException.
        for (error in listOf(ProviderException("sb"), InvalidKeyException("sb"))) {
            val generation = FakeSlot(onGenerate = { if (it) throw error })
            StrongBoxFallback.create(generation)
            assertEquals(fellBack, generation.calls)
        }
        val selfTestErrors = listOf(
            ProviderException("sb"),
            InvalidKeyException("sb"),
            // What the self-test throws for a signature that does not verify.
            BridgeSecurityException(ErrorCodes.KEY_FAILURE),
        )
        for (error in selfTestErrors) {
            val selfTest = FakeSlot(onSelfTest = { if (it) throw error })
            StrongBoxFallback.create(selfTest)
            assertEquals(fellBackAfterTest, selfTest.calls)
        }
    }

    @Test
    fun secondFailureIsReportedWithTheFirstOneAttached() {
        val errors = mapOf(true to ProviderException("sb"), false to ProviderException("tee"))
        val slot = FakeSlot(onSelfTest = { throw errors.getValue(it) })
        val thrown = assertThrows(ProviderException::class.java) { StrongBoxFallback.create(slot) }
        assertSame(errors[false], thrown)
        assertSame(errors[true], thrown.suppressed.single())
        assertEquals(fellBackAfterTest, slot.calls)
    }

    @Test
    fun failedDeleteStopsTheSecondAttempt() {
        val slot = FakeSlot(
            onGenerate = { throw ProviderException("sb") },
            onDelete = { fail(ErrorCodes.KEY_FAILURE) },
        )
        assertEquals(ErrorCodes.KEY_FAILURE, codeOf(slot))
        assertEquals(listOf("strongbox", "delete"), slot.calls)
    }

    @Test
    fun softwareAndUnknownKeysAreRefusedInEitherAttempt() {
        for (level in listOf(KeySecurityLevel.SOFTWARE, KeySecurityLevel.UNKNOWN)) {
            val first = FakeSlot(level = { level })
            assertEquals(ErrorCodes.KEY_NOT_HARDWARE_BACKED, codeOf(first))
            assertEquals(listOf("strongbox", "test"), first.calls)

            val second = FakeSlot(
                onGenerate = { if (it) throw ProviderException("sb") },
                level = { level },
            )
            assertEquals(ErrorCodes.KEY_NOT_HARDWARE_BACKED, codeOf(second))
            assertEquals(fellBack, second.calls)
        }
    }

    @Test
    fun unrelatedErrorsDoNotFallBack() {
        val bug = FakeSlot(onGenerate = { throw IllegalStateException("bug") })
        assertThrows(IllegalStateException::class.java) { StrongBoxFallback.create(bug) }
        assertEquals(listOf("strongbox"), bug.calls)

        val other = FakeSlot(onSelfTest = { fail(ErrorCodes.KEY_MISSING) })
        assertEquals(ErrorCodes.KEY_MISSING, codeOf(other))
        assertEquals(listOf("strongbox", "test"), other.calls)
    }
}
