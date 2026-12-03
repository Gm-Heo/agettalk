package io.initl.agettalk.security

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatWriter
import com.google.zxing.common.BitMatrix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class QrDecoderTest {

    private val payload =
        """{"v":1,"bridgeId":"b","serverName":"Home PC","pairingToken":"${"A".repeat(43)}"}"""

    /** A frame like a camera Y plane: [stride] bytes per row, mid-grey padding, code centred. */
    private fun frame(
        matrix: BitMatrix,
        width: Int,
        height: Int,
        stride: Int = width,
        scale: Int = 4,
    ): ByteArray {
        val luma = ByteArray(stride * height) { 0x80.toByte() }
        for (y in 0 until height) for (x in 0 until width) luma[y * stride + x] = 0xF0.toByte()
        val left = (width - matrix.width * scale) / 2
        val top = (height - matrix.height * scale) / 2
        for (my in 0 until matrix.height) for (mx in 0 until matrix.width) {
            if (!matrix.get(mx, my)) continue
            for (dy in 0 until scale) for (dx in 0 until scale) {
                luma[(top + my * scale + dy) * stride + left + mx * scale + dx] = 0x10
            }
        }
        return luma
    }

    private fun encode(text: String, format: BarcodeFormat = BarcodeFormat.QR_CODE): BitMatrix =
        MultiFormatWriter().encode(
            text,
            format,
            0,
            0,
            mapOf(EncodeHintType.CHARACTER_SET to "UTF-8", EncodeHintType.MARGIN to 4),
        )

    @Test
    fun decodesAPairingQr() {
        val out = QrDecoder().decode(frame(encode(payload), 640, 480), 640, 640, 480)
        assertTrue(out is QrDecoder.Outcome.Text)
        assertEquals(payload, (out as QrDecoder.Outcome.Text).text)
    }

    @Test
    fun honoursRowStrideAndAShortLastRow() {
        val stride = 704
        val full = frame(encode(payload), 640, 480, stride)
        // Camera buffers may end right after the last row's pixels.
        val trimmed = full.copyOf(stride * 479 + 640)
        val out = QrDecoder().decode(trimmed, stride, 640, 480)
        assertEquals(payload, (out as QrDecoder.Outcome.Text).text)
    }

    @Test
    fun decodesNonAsciiTextAsUtf8() {
        val text = """{"serverName":"집 PC"}"""
        val out = QrDecoder().decode(frame(encode(text), 640, 480), 640, 640, 480)
        assertEquals(text, (out as QrDecoder.Outcome.Text).text)
    }

    @Test
    fun ignoresFramesWithoutAQrCode() {
        val decoder = QrDecoder()
        val blank = ByteArray(640 * 480) { 0x80.toByte() }
        assertNull(decoder.decode(blank, 640, 640, 480))
        val noise = java.util.Random(7).let { r -> ByteArray(640 * 480) { r.nextInt().toByte() } }
        assertNull(decoder.decode(noise, 640, 640, 480))
        // Other barcode formats are not read.
        val other = frame(encode("12345678", BarcodeFormat.CODE_128), 640, 480, scale = 2)
        assertNull(decoder.decode(other, 640, 640, 480))
    }

    @Test
    fun refusesTextOverTheLimitWithoutReturningIt() {
        val decoder = QrDecoder(maxBytes = 64)
        val long = "x".repeat(65)
        assertSame(
            QrDecoder.Outcome.TooLarge,
            decoder.decode(frame(encode(long), 640, 480), 640, 640, 480),
        )
        val exact = "x".repeat(64)
        val out = decoder.decode(frame(encode(exact), 640, 480), 640, 640, 480)
        assertEquals(exact, (out as QrDecoder.Outcome.Text).text)
        // Counted in UTF-8 bytes, not characters: 22 Hangul syllables are 66 bytes.
        assertSame(
            QrDecoder.Outcome.TooLarge,
            decoder.decode(frame(encode("가".repeat(22)), 640, 480), 640, 640, 480),
        )
    }

    @Test
    fun theDefaultLimitMatchesTheProtocol() {
        assertEquals(4096, QrDecoder.MAX_PAYLOAD_BYTES)
    }

    @Test
    fun rejectsInconsistentFrameSizes() {
        val decoder = QrDecoder()
        assertNull(decoder.decode(ByteArray(10), 4, 4, 4))
        assertNull(decoder.decode(ByteArray(100), 2, 4, 4))
        assertNull(decoder.decode(ByteArray(100), 10, 0, 4))
    }

    @Test
    fun aDecodedTextIsNeverInToString() {
        val out = QrDecoder().decode(frame(encode(payload), 640, 480), 640, 640, 480)!!
        assertTrue(!out.toString().contains("AAAA"))
    }
}
