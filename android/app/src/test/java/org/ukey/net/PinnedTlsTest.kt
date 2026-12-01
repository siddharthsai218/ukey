package org.ukey.net

import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.junit.Assert.assertThrows
import org.junit.Test
import org.ukey.crypto.Hex

class PinnedTlsTest {
    @Test fun requiresTheSpecificLaptopCertificate() {
        // Use a real DER certificate; the test needs only its public bytes.
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        val certificate = factory.trustManagers.filterIsInstance<X509TrustManager>()
            .flatMap { it.acceptedIssuers.toList() }.first { runCatching { it.checkValidity() }.isSuccess }
        val fp = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
        PinnedTls.trustManager(Hex.encode(fp)).checkServerTrusted(arrayOf(certificate), "EC")
        fp[0] = (fp[0].toInt() xor 1).toByte()
        assertThrows(CertificateException::class.java) {
            PinnedTls.trustManager(Hex.encode(fp)).checkServerTrusted(arrayOf(certificate), "EC")
        }
    }
}
