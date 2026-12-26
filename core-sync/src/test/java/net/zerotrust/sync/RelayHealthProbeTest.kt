package net.zerotrust.sync

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayHealthProbeTest {
    private val healthy = """{"status":"healthy","version":4,"max_versions_per_vault":300}"""

    @Test
    fun probeRequestsHealthOnlyAndDoesNotSendVaultCredentials() = runBlocking {
        var request: CapturedHttpRequest? = null
        val response = healthy.dropLast(1) + ""","admission":"accepted"}"""
        LoopbackRelayTestServer {
            request = it
            TestServerResponse.Fixed(200, body = response.toByteArray())
        }.use { server ->
            val key = CharArray(15) { 'x' }
            try {
                val result = RelayApiClient.probeEndpoint(
                    "http://localhost:${server.port}/api/sync/auth", SyncNamespace.SECURE_NOTES, key
                )
                val observed = requireNotNull(request)
                assertEquals("/api/sync/notes/health", observed.path)
                assertEquals("GET", observed.method)
                assertEquals("", observed.body)
                assertEquals("admission", observed.headers["x-zt-probe"])
                assertEquals(String(key), observed.headers["x-zt-relay-key"])
                assertFalse(observed.headers.containsKey("x-zt-vault-id"))
                assertFalse(observed.headers.containsKey("x-zt-auth-token"))
                assertTrue(result.reachable && result.latencyMs >= 0)
                assertFalse(result.httpsVerified)
                assertEquals("4", result.serverVersion)
                assertEquals(300, result.maxVersions)
                assertEquals(RelayAdmissionStatus.ACCEPTED, result.admissionStatus)
            } finally {
                key.fill('\u0000')
            }
        }
    }

    @Test
    fun oldRelayDoesNotImplyAdmissionSuccess() = runBlocking {
        LoopbackRelayTestServer { TestServerResponse.Fixed(200, body = healthy.toByteArray()) }.use { server ->
            val result = RelayApiClient.probeEndpoint(
                "http://localhost:${server.port}/api/sync", SyncNamespace.AUTHENTICATOR
            )
            assertTrue(result.reachable)
            assertEquals(RelayAdmissionStatus.UNKNOWN, result.admissionStatus)
        }
    }

    @Test
    fun rejectsRedirectsBadStatusAndOversizedOrUntrustedHealthData() = runBlocking {
        for ((code, data) in listOf(302 to "", 403 to "detail", 429 to "detail", 200 to "x".repeat(17000),
            200 to healthy.replace("4,", "\"detail\","), 200 to "[]")) {
            LoopbackRelayTestServer { TestServerResponse.Fixed(status = code, body = data.toByteArray()) }.use { server ->
                val result = RelayApiClient.probeEndpoint("http://localhost:${server.port}/api/sync", SyncNamespace.AUTHENTICATOR)
                assertFalse(result.message.contains("detail"))
                assertEquals(code == 403 || code == 429, result.reachable)
                if (code == 403) assertEquals(RelayAdmissionStatus.REJECTED, result.admissionStatus)
            }
        }
    }
}
