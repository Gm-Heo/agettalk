package io.initl.agettalk.security

import com.google.zxing.BinaryBitmap
import com.google.zxing.ChecksumException
import com.google.zxing.DecodeHintType
import com.google.zxing.FormatException
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Finds a QR code in one camera frame (its luminance plane). Only QR codes are decoded: a frame
 * without one, or with any other barcode, gives null. Not thread-safe; one per analyzer thread.
 *
 * The text holds a one-time pairing token. It is only returned: never logged, stored or copied.
 * [Outcome.Text] is not a data class, so its `toString` cannot print it.
 */
internal class QrDecoder(private val maxBytes: Int = MAX_PAYLOAD_BYTES) {

    sealed interface Outcome {
        class Text(val text: String) : Outcome

        /** A QR code whose text is longer than [maxBytes] UTF-8 bytes. Its text is dropped. */
        object TooLarge : Outcome
    }

    private val reader = QRCodeReader()
    private val hints = mapOf<DecodeHintType, Any>(
        // Byte segments without an ECI are read as UTF-8 (the pairing QR is JSON).
        DecodeHintType.CHARACTER_SET to "UTF-8",
        DecodeHintType.TRY_HARDER to true,
    )

    /**
     * [luma] holds [height] rows of [rowStride] bytes, one byte per pixel; only the first [width]
     * bytes of each row are used, and the last row may be [width] bytes long.
     */
    fun decode(luma: ByteArray, rowStride: Int, width: Int, height: Int): Outcome? {
        if (width <= 0 || height <= 0 || rowStride < width ||
            luma.size.toLong() < rowStride.toLong() * (height - 1) + width
        ) {
            return null
        }
        val source = PlanarYUVLuminanceSource(luma, rowStride, height, 0, 0, width, height, false)
        val text = try {
            reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (_: NotFoundException) {
            null
        } catch (_: ChecksumException) {
            null
        } catch (_: FormatException) {
            null
        } catch (_: RuntimeException) {
            // A malformed frame must not crash the scanner. Not logged: it may hold the token.
            null
        } finally {
            reader.reset()
        }
        if (text.isNullOrEmpty()) return null
        return if (text.toByteArray(Charsets.UTF_8).size > maxBytes) {
            Outcome.TooLarge
        } else {
            Outcome.Text(text)
        }
    }

    companion object {
        /** Must match `ProtocolLimits.maxQrPayloadBytes` in `lib/protocol/limits.dart`. */
        const val MAX_PAYLOAD_BYTES = 4 * 1024
    }
}
