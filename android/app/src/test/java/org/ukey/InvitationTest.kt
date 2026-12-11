package org.ukey

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class InvitationTest {
    private val raw = """{"v":1,"ip":"192.0.2.1","port":8443,"pin":"${"ab".repeat(16)}","fp":"${"cd".repeat(32)}","name":"Fedora"}"""

    @Test fun cameraAndPasteAgreeOnLaptopIdentity() {
        val pixels = QRCodeWriter().encode(raw, BarcodeFormat.QR_CODE, 384, 384)
        val luma = ByteArray(384 * 384) { if (pixels[it % 384, it / 384]) 0 else 0xff.toByte() }
        val source = PlanarYUVLuminanceSource(luma, 384, 384, 0, 0, 384, 384, false)
        val scanned = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source))).text
        assertEquals(Invitation.parse(raw), Invitation.parse(scanned))
        assertEquals("cd".repeat(32), Invitation.parse(scanned).laptop.fingerprint)
    }

    @Test fun refusesMalformedOrAmbiguousInvitations() {
        val malformed = listOf(raw + "extra", raw.replace("8443", "65536"), raw.replace("8443", "\"8443\""),
            raw.replace("Fedora", "A\\u202EB"), raw.replace("192.0.2.1", "host/?secret"),
            raw.replace("ab".repeat(16), "123456"), raw.replace("cd".repeat(32), "cd"), raw.repeat(20))
        for (text in malformed) assertThrows(Exception::class.java) { Invitation.parse(text) }
    }
}
