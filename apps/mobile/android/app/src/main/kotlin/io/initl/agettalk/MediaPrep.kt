package io.initl.agettalk

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageDecoder
import android.media.MediaMetadataRetriever
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Phone-side preparation of AI chat attachments (docs/design/attachments.md §6.3, owner decision §12.4).
 *
 * - `prepareImage(path, maxSide, quality)`: camera and library JPEG/HEIC/HEIF are decoded with the
 *   EXIF orientation applied (ImageDecoder does that), scaled so the long edge is at most `maxSide`
 *   (never enlarged) and written again as JPEG at `quality` into `cacheDir/attach-prep`. Bitmap.compress
 *   writes no EXIF, GPS or other metadata. PNG/GIF/WebP are left as they are (header size only).
 *   Returns `{path, width, height, bytes, thumb}`; `thumb` is a JPEG with a long edge of 512, at most
 *   64 KiB.
 * - `posterFrame(path)`: the first sync frame as a 512 px JPEG thumb and the duration in ms.
 *
 * Only files inside the app's cache directory are read (that is where image_picker and
 * file_selector put their copies). Work runs on one background thread; nothing is logged.
 */
class MediaPrep(private val context: Context, messenger: BinaryMessenger) :
    MethodChannel.MethodCallHandler {

    private val channel = MethodChannel(messenger, CHANNEL)
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    init {
        channel.setMethodCallHandler(this)
    }

    fun dispose() {
        channel.setMethodCallHandler(null)
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            // The cache root the Dart sweep may clean (known picker and attach-prep shapes only).
            "cacheRoot" -> result.success(context.cacheDir.path)
            "prepareImage" -> {
                val path = call.argument<String>("path")
                val maxSide = call.argument<Int>("maxSide") ?: DEFAULT_MAX_SIDE
                val quality = call.argument<Int>("quality") ?: DEFAULT_QUALITY
                if (path == null || maxSide !in 64..MAX_SIDE || quality !in 1..100) {
                    result.error(ERR_INVALID, null, null)
                    return
                }
                run(result) { prepareImage(cacheFile(path), maxSide, quality) }
            }
            "posterFrame" -> {
                val path = call.argument<String>("path")
                if (path == null) {
                    result.error(ERR_INVALID, null, null)
                    return
                }
                run(result) { posterFrame(cacheFile(path)) }
            }
            else -> result.notImplemented()
        }
    }

    private fun run(result: MethodChannel.Result, work: () -> Map<String, Any?>) {
        try {
            worker.execute {
                val out = try {
                    Result.success(work())
                } catch (e: Throwable) {
                    Result.failure(e)
                }
                main.post {
                    out.fold(
                        onSuccess = { result.success(it) },
                        onFailure = {
                            result.error(if (it is ImageTooLarge) ERR_DIMENSIONS else ERR_FAILED, null, null)
                        },
                    )
                }
            }
        } catch (e: Exception) {
            result.error(ERR_FAILED, null, null)
        }
    }

    /** The file, only if it is inside the app cache directory. */
    private fun cacheFile(path: String): File {
        val f = File(path).canonicalFile
        val root = context.cacheDir.canonicalFile
        require(f.path.startsWith(root.path + File.separator) && f.isFile) { "outside cache" }
        return f
    }

    private fun outDir(): File {
        val d = File(context.cacheDir, OUT_DIR)
        if (!d.isDirectory) d.mkdirs()
        // Leftovers of earlier runs (sent or abandoned) are removed after a day.
        val old = System.currentTimeMillis() - MAX_AGE_MS
        d.listFiles()?.forEach { if (it.isFile && it.lastModified() < old) it.delete() }
        return d
    }

    /** An original (PNG/GIF/WebP) the Bridge would refuse: over 8192 px on a side or 24 MP. */
    private class ImageTooLarge : Exception()

    private fun prepareImage(file: File, maxSide: Int, quality: Int): Map<String, Any?> {
        // Header only, before any decode: a huge original is refused without allocating pixels.
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.path, bounds)
        val headerMime = bounds.outMimeType
        if (headerMime != null && headerMime !in REENCODE_MIMES) {
            val w = bounds.outWidth.toLong()
            val h = bounds.outHeight.toLong()
            if (w > MAX_SIDE || h > MAX_SIDE || w * h > MAX_ORIGINAL_PIXELS) throw ImageTooLarge()
        }
        var mime = ""
        var srcW = 0
        var srcH = 0
        var reencode = false
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(file)) { decoder, info, _ ->
            mime = info.mimeType
            srcW = info.size.width
            srcH = info.size.height
            reencode = mime in REENCODE_MIMES
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            // Re-encoded photos are decoded at the final size; originals only at thumbnail size.
            val (w, h) = fit(srcW, srcH, if (reencode) maxSide else THUMB_SIDE)
            if (w != srcW || h != srcH) decoder.setTargetSize(w, h)
        }
        try {
            val thumb = jpegThumb(bitmap)
            if (!reencode) {
                // Also from the decoder's header (BitmapFactory may not know every format).
                if (srcW > MAX_SIDE || srcH > MAX_SIDE ||
                    srcW.toLong() * srcH.toLong() > MAX_ORIGINAL_PIXELS
                ) {
                    throw ImageTooLarge()
                }
                return mapOf(
                    "path" to file.path,
                    "width" to srcW,
                    "height" to srcH,
                    "bytes" to file.length().toInt(),
                    "thumb" to thumb,
                )
            }
            val out = File(outDir(), "${UUID.randomUUID()}.jpg")
            val flat = opaque(bitmap)
            try {
                FileOutputStream(out).use { s ->
                    check(flat.compress(Bitmap.CompressFormat.JPEG, quality, s)) { "encode" }
                }
            } catch (e: Throwable) {
                out.delete()
                throw e
            } finally {
                if (flat !== bitmap) flat.recycle()
            }
            return mapOf(
                "path" to out.path,
                "width" to bitmap.width,
                "height" to bitmap.height,
                "bytes" to out.length().toInt(),
                "thumb" to thumb,
            )
        } finally {
            bitmap.recycle()
        }
    }

    private fun posterFrame(file: File): Map<String, Any?> {
        val r = MediaMetadataRetriever()
        try {
            r.setDataSource(file.path)
            val duration = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                ?.toLongOrNull()
            val frame = r.getScaledFrameAtTime(
                0,
                MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
                THUMB_SIDE,
                THUMB_SIDE,
            )
            val thumb = frame?.let {
                try {
                    jpegThumb(it)
                } finally {
                    it.recycle()
                }
            }
            return mapOf("thumb" to thumb, "durationMs" to duration?.toInt())
        } finally {
            r.release()
        }
    }

    /** A JPEG with a long edge of at most 512 px and at most 64 KiB, or null. */
    private fun jpegThumb(src: Bitmap): ByteArray? {
        var side = THUMB_SIDE
        while (side >= 128) {
            val (w, h) = fit(src.width, src.height, side)
            val scaled = if (w == src.width && h == src.height) src else Bitmap.createScaledBitmap(src, w, h, true)
            val flat = opaque(scaled)
            try {
                for (q in THUMB_QUALITIES) {
                    val bytes = ByteArrayOutputStream().use { s ->
                        flat.compress(Bitmap.CompressFormat.JPEG, q, s)
                        s.toByteArray()
                    }
                    if (bytes.size <= MAX_THUMB_BYTES) return bytes
                }
            } finally {
                if (flat !== src) flat.recycle()
                if (scaled !== src && scaled !== flat) scaled.recycle()
            }
            side /= 2
        }
        return null
    }

    /** JPEG has no alpha: transparent pixels are drawn on white instead of black. */
    private fun opaque(b: Bitmap): Bitmap {
        if (!b.hasAlpha()) return b
        val out = Bitmap.createBitmap(b.width, b.height, Bitmap.Config.ARGB_8888)
        Canvas(out).apply {
            drawColor(Color.WHITE)
            drawBitmap(b, 0f, 0f, null)
        }
        return out
    }

    companion object {
        const val CHANNEL = "io.initl.agettalk/media_prep"
        private const val ERR_INVALID = "media.invalid"
        private const val ERR_FAILED = "media.failed"
        private const val ERR_DIMENSIONS = "media.dimensions"

        /** The Bridge refuses larger originals (attachments.md §4): checked before upload. */
        private const val MAX_ORIGINAL_PIXELS = 24_000_000L
        private const val DEFAULT_MAX_SIDE = 2048
        private const val DEFAULT_QUALITY = 85
        private const val MAX_SIDE = 8192
        private const val THUMB_SIDE = 512
        private const val MAX_THUMB_BYTES = 64 * 1024
        private val THUMB_QUALITIES = intArrayOf(80, 65, 50, 35)
        private const val OUT_DIR = "attach-prep"
        private const val MAX_AGE_MS = 24L * 60 * 60 * 1000
        private val REENCODE_MIMES = setOf("image/jpeg", "image/heif", "image/heic")

        /** Scales (w, h) so the long edge is at most [side]; never enlarges. */
        fun fit(w: Int, h: Int, side: Int): Pair<Int, Int> {
            val long = max(w, h)
            if (long <= side || long <= 0) return w to h
            val s = side.toDouble() / long
            return max(1, (w * s).roundToInt()) to max(1, (h * s).roundToInt())
        }
    }
}
