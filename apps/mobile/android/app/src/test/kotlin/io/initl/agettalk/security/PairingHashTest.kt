package io.initl.agettalk.security

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Checks the helpers of [BridgeInteropTest]. Needs no bridge, so it always runs. */
class PairingHashTest {
    private val bridgeId = "00000000-0000-4000-8000-000000000001"
    private val serverSpki = "server-spki".toByteArray()
    private val deviceSpki = "device-spki".toByteArray()
    private val clientNonce = ByteArray(32) { 1 }
    private val serverNonce = ByteArray(32) { 2 }

    @Test
    fun matchesTheProtocolVectors() {
        val commitment = PairingHash.commitment(bridgeId, serverSpki, deviceSpki, clientNonce)
        assertEquals(
            "sybgeWj4xqIV8GDvzVz8VDSb8cG4qvaNp0QyInEN6R0",
            Base64.getUrlEncoder().withoutPadding().encodeToString(commitment),
        )
        assertEquals(
            "510148",
            PairingHash.sas(bridgeId, serverSpki, deviceSpki, clientNonce, serverNonce),
        )
    }

    @Test
    fun failureMessagesHideSecrets() {
        val token = "Ab-_".repeat(11).take(43)
        for (line in listOf("{\"v\":1,\"pairingToken\":\"$token\"}", "x $token y", token)) {
            assertFalse(token in BridgeConsole.redact(line))
        }
        assertFalse("123456" in BridgeConsole.redact("  Code: 123456"))
        assertTrue(bridgeId in BridgeConsole.redact("bridgeId:     $bridgeId"))
    }
}
