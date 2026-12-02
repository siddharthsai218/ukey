package org.ukey.net

import java.io.IOException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class EndpointRoutesTest {
    private val stale = Endpoint("192.0.2.1", 8443)
    private val current = Endpoint("192.0.2.2", 8443)

    @Test fun addressChangesAndDuplicateAdvertisements() = runBlocking {
        val tried = mutableListOf<Endpoint>()
        val connected = connectFirst(listOf(stale), { listOf(stale, current) }) {
            tried.add(it)
            if (it == stale) throw IOException("peer unavailable or certificate mismatch")
            "authenticated"
        }
        assertEquals(current to "authenticated", connected)
        assertEquals(listOf(stale, current), tried)
    }

    @Test fun rejectedCredentialsRequireDeliberatePairing() {
        assertThrows(AuthenticationRejected::class.java) {
            runBlocking {
                connectFirst(listOf(stale), { error("identity already verified") }) {
                    throw AuthenticationRejected("revoked")
                }
            }
        }
    }
}
