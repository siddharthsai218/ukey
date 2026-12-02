package org.ukey.net

import java.net.Socket
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import org.ukey.crypto.Hex

internal object PinnedTls {
    internal fun trustManager(pin: String): X509TrustManager {
        val expected = Hex.decode(pin.replace(":", "")).also { require(it.size == 32) }
        return object : X509TrustManager {
            override fun getAcceptedIssuers() = emptyArray<X509Certificate>()
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                throw CertificateException("Client certificates not supported")
            }
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                val leaf = chain.firstOrNull() ?: throw CertificateException("Missing laptop certificate")
                leaf.checkValidity()
                if (!MessageDigest.isEqual(expected, MessageDigest.getInstance("SHA-256").digest(leaf.encoded))) {
                    throw CertificateException("Laptop certificate changed. Verify a new invitation on the laptop.")
                }
            }
        }
    }

    fun wrap(raw: Socket, host: String, port: Int, pin: String): SSLSocket {
        val context = SSLContext.getInstance("TLSv1.3")
        context.init(null, arrayOf(trustManager(pin)), null)
        return (context.socketFactory.createSocket(raw, host, port, true) as SSLSocket).apply {
            enabledProtocols = arrayOf("TLSv1.3")
        }
    }
}
