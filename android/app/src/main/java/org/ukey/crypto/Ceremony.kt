package org.ukey.crypto

import java.nio.ByteBuffer
import java.security.MessageDigest

/** Authenticator data actually covered by the biometric-authorized signature. */
object Ceremony {
    private fun hash(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)
    private fun header(rp: String, flags: Byte, counter: Long) =
        hash(rp.toByteArray(Charsets.UTF_8)) + flags + ByteBuffer.allocate(4).putInt(counter.toInt()).array()

    fun enrollment(rp: String, counter: Long, aaguid: ByteArray, id: ByteArray, x: ByteArray, y: ByteArray): ByteArray {
        require(counter in 0..0xffffffffL && aaguid.size == 16 && id.size == 32 && x.size == 32 && y.size == 32)
        // Canonical CBOR for an ES256 EC2 key: kty, alg, crv, x, y.
        val cose = Hex.decode("a5010203262001215820") + x + Hex.decode("225820") + y
        return header(rp, 0x45, counter) + aaguid + byteArrayOf(0, id.size.toByte()) + id + cose
    }

    fun digest(data: ByteArray, challenge: ByteArray): ByteArray {
        require(challenge.size == 32)
        return hash(data + challenge)
    }

    fun verifyAssertion(rp: String, data: ByteArray, challenge: ByteArray, claimedDigest: ByteArray): ByteArray {
        require(data.size == 37 && data[32] == 0x05.toByte()) { "Unexpected assertion flags or length" }
        require(MessageDigest.isEqual(data.copyOf(32), hash(rp.toByteArray(Charsets.UTF_8)))) { "Site mismatch" }
        return digest(data, challenge).also {
            require(MessageDigest.isEqual(it, claimedDigest)) { "Challenge mismatch" }
        }
    }
}
