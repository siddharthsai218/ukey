package org.ukey.crypto

import java.util.Properties
import org.junit.Assert.assertArrayEquals
import org.junit.Test

class CeremonyVectorTest {
    private val vector = Properties().apply {
        requireNotNull(CeremonyVectorTest::class.java.getResourceAsStream("/approval.properties")).use { load(it) }
    }
    private fun bytes(name: String) = Hex.decode(vector.getProperty(name))

    @Test fun enrollmentMatchesHostBytesWithUnsignedCounter() {
        val data = Ceremony.enrollment(vector.getProperty("rp"), vector.getProperty("counter").toLong(),
            bytes("aaguid"), bytes("id"), bytes("x"), bytes("y"))
        assertArrayEquals(bytes("registration"), data)
        assertArrayEquals(bytes("regDigest"), Ceremony.digest(data, bytes("challenge")))
    }

    @Test fun assertionAcceptsTheHostDigestForThisSite() {
        assertArrayEquals(bytes("assertDigest"), Ceremony.verifyAssertion(vector.getProperty("rp"),
            bytes("assertion"), bytes("challenge"), bytes("assertDigest")))
    }
}
