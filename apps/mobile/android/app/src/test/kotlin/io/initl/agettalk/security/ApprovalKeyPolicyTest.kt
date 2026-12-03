package io.initl.agettalk.security

import io.initl.agettalk.security.ApprovalSigningInputTest.Companion.BRIDGE
import java.io.File
import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Security review S7 #1 (KeyInfo enforcement) and #4 (the committed-key index). */
class ApprovalKeyPolicyTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val refused = ErrorCodes.KEY_NOT_HARDWARE_BACKED
    private val both = ApprovalKeyPolicy.REQUESTED_TYPE

    private fun auth(
        required: Boolean = true,
        enforced: Boolean = true,
        type: Int? = both,
        validity: Int = 0,
    ) = ApprovalKeyAuth(required, enforced, type, validity)

    private fun problem(
        auth: ApprovalKeyAuth = auth(),
        level: KeySecurityLevel = KeySecurityLevel.TRUSTED_ENVIRONMENT,
        sdk: Int = 34,
    ) = ApprovalKeyPolicy.problem(level, auth, sdk)

    @Test
    fun requestedTypeIsBiometricStrongOrDeviceCredential() {
        // KeyProperties.AUTH_DEVICE_CREDENTIAL = 1, AUTH_BIOMETRIC_STRONG = 2.
        assertEquals(3, ApprovalKeyPolicy.REQUESTED_TYPE)
    }

    @Test
    fun acceptsWhatWasRequested() {
        assertNull(problem())
        assertNull(problem(level = KeySecurityLevel.STRONGBOX))
        assertNull(problem(level = KeySecurityLevel.UNKNOWN_SECURE, sdk = 30))
        // API 29–30 report "every use" as -1.
        assertNull(problem(auth(validity = -1), sdk = 30))
        // API 29 cannot report the type.
        assertNull(problem(auth(type = null, validity = -1), sdk = 29))
    }

    @Test
    fun refusesAuthenticationThatIsNotHardwareEnforced() {
        assertEquals(refused, problem(auth(enforced = false)))
        assertEquals(refused, problem(auth(enforced = false, type = null, validity = -1), sdk = 29))
    }

    @Test
    fun refusesKeysWithoutUserAuthentication() {
        assertEquals(refused, problem(auth(required = false)))
        assertEquals(refused, problem(auth(required = false, enforced = false)))
    }

    @Test
    fun refusesATimeWindow() {
        assertEquals(refused, problem(auth(validity = 1)))
        assertEquals(refused, problem(auth(validity = 300)))
    }

    @Test
    fun refusesOtherAuthenticatorTypesFromApi30() {
        assertEquals(refused, problem(auth(type = 2), sdk = 30)) // biometric only
        assertEquals(refused, problem(auth(type = 1), sdk = 30)) // device credential only
        assertEquals(refused, problem(auth(type = 0), sdk = 34))
        assertEquals(refused, problem(auth(type = null), sdk = 30))
    }

    @Test
    fun refusesSoftwareAndUnknownLevels() {
        assertEquals(refused, problem(level = KeySecurityLevel.SOFTWARE))
        assertEquals(refused, problem(level = KeySecurityLevel.UNKNOWN))
    }

    @Test
    fun indexRoundTripAndClear() {
        val dir = File(folder.root, "approval-keys")
        val index = FileApprovalKeyIndex(dir)
        assertNull(index.active(BRIDGE))
        val alias = ApprovalAliases.new(BRIDGE, SecureRandom())
        index.setActive(BRIDGE, alias)
        assertEquals(alias, FileApprovalKeyIndex(dir).active(BRIDGE))
        index.clear(BRIDGE)
        index.clear(BRIDGE)
        assertNull(index.active(BRIDGE))
    }

    @Test
    fun indexRefusesForeignAndDamagedEntries() {
        val dir = File(folder.root, "approval-keys")
        val index = FileApprovalKeyIndex(dir)
        val other = "00000000-0000-4000-8000-000000000002"
        val foreign = ApprovalAliases.new(other, SecureRandom())
        assertEquals(
            ErrorCodes.INVALID_ARGUMENT,
            assertThrows(BridgeSecurityException::class.java) { index.setActive(BRIDGE, foreign) }.code,
        )
        index.setActive(other, foreign)
        // A file that names another bridge's key is not trusted.
        File(dir, "$other.active").copyTo(File(dir, "$BRIDGE.active"))
        assertNull(index.active(BRIDGE))
        File(dir, "$BRIDGE.active").writeText("garbage")
        assertNull(index.active(BRIDGE))
        assertEquals(
            ErrorCodes.INVALID_ARGUMENT,
            assertThrows(BridgeSecurityException::class.java) { index.active("../x") }.code,
        )
    }
}
