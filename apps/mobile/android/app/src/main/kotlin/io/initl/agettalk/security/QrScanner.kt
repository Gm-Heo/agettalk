package io.initl.agettalk.security

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import androidx.annotation.RequiresApi
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.UseCase
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * `qr.scan` and `qr.cancel`: one camera scan for the pairing QR code.
 *
 * The scanner is a view laid over the Flutter view **in the same window**, not a new activity or
 * dialog window. So the activity stays resumed (Flutter's lifecycle does not change and the app
 * does not lock), and `FLAG_SECURE`, which is set again when the scanner opens, also covers the
 * camera preview. The preview is a `TextureView` (`PreviewView` COMPATIBLE mode), drawn into this
 * window's surface: a `SurfaceView` would be a separate surface.
 *
 * - Replies once: `{text}` for a QR code, null when cancelled (button, back, `qr.cancel`, or the
 *   activity stopping), or an error code: `busy`, `qr.no_camera`, `qr.permission_denied`,
 *   `qr.permission_permanently_denied`, `qr.camera_failed`, `qr.too_large`.
 * - When the activity stops (home, app switch, screen off) the scan is cancelled and the camera is
 *   released. Coming back never shows the scanner over Flutter's lock screen.
 * - Frames that hold no QR code are ignored. The decoded text holds a one-time pairing token: it
 *   goes only into the reply, and is never logged, stored or copied.
 * - [dispose] (engine shutdown) closes everything without replying.
 *
 * Main thread only, except [Session.analyze], which runs on the session's analyzer thread.
 */
internal class QrScanner(private val activity: () -> Activity?) {

    private var session: Session? = null

    fun scan(result: MethodChannel.Result) {
        if (session != null) fail(ErrorCodes.BUSY)
        val host = activity() ?: fail(ErrorCodes.INTERNAL)
        if (!host.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            fail(ErrorCodes.QR_NO_CAMERA)
        }
        val s = Session(host, result)
        session = s
        if (host.checkSelfPermission(CAMERA) == PackageManager.PERMISSION_GRANTED) {
            open(s)
        } else {
            s.state = State.REQUESTING
            host.requestPermissions(arrayOf(CAMERA), REQUEST_CODE)
        }
    }

    /** `qr.cancel`: ends the scan in progress, if any (its reply is null). */
    fun cancel() {
        session?.let { finish(it, Done.Cancelled) }
    }

    /** From the activity. Returns true if the result was ours. */
    fun onRequestPermissionsResult(requestCode: Int, grantResults: IntArray): Boolean {
        if (requestCode != REQUEST_CODE) return false
        val s = session ?: return true
        if (s.state != State.REQUESTING) return true
        when {
            // Asked again: the permission itself decides, not which request this answer is for.
            s.host.checkSelfPermission(CAMERA) == PackageManager.PERMISSION_GRANTED -> open(s)
            // The request was interrupted.
            grantResults.isEmpty() -> finish(s, Done.Cancelled)
            // Denied, and Android will ask again next time.
            s.host.shouldShowRequestPermissionRationale(CAMERA) ->
                finish(s, Done.Failed(ErrorCodes.QR_PERMISSION_DENIED))
            // "Don't ask again", denied twice, or set in Settings. (Android 11+ also lands here
            // when a first dialog is dismissed without an answer; the message covers both.)
            else -> finish(s, Done.Failed(ErrorCodes.QR_PERMISSION_PERMANENTLY_DENIED))
        }
        return true
    }

    /** From the activity's `onStop`: the app is leaving the screen, so the scan ends. */
    fun onStop() = cancel()

    /** From the activity's `onBackPressed` (Android 12L and older, or no back callbacks). */
    fun onBackPressed(): Boolean {
        val s = session ?: return false
        if (s.state != State.OPEN) return false
        finish(s, Done.Cancelled)
        return true
    }

    fun dispose() {
        val s = session ?: return
        session = null
        s.close()
    }

    private fun open(s: Session) {
        s.state = State.OPEN
        try {
            s.showOverlay { if (session === s) finish(s, Done.Cancelled) }
        } catch (_: Exception) {
            finish(s, Done.Failed(ErrorCodes.QR_CAMERA_FAILED))
            return
        }
        val future = ProcessCameraProvider.getInstance(s.host)
        future.addListener({
            if (session !== s) return@addListener
            val provider = try {
                future.get()
            } catch (_: Exception) {
                finish(s, Done.Failed(ErrorCodes.QR_CAMERA_FAILED))
                return@addListener
            }
            bind(s, provider)
        }, s.host.mainExecutor)
    }

    private fun bind(s: Session, provider: ProcessCameraProvider) {
        val selector = try {
            when {
                provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA) ->
                    CameraSelector.DEFAULT_BACK_CAMERA
                provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA) ->
                    CameraSelector.DEFAULT_FRONT_CAMERA
                else -> null
            }
        } catch (_: Exception) {
            null
        }
        if (selector == null) {
            finish(s, Done.Failed(ErrorCodes.QR_NO_CAMERA))
            return
        }
        val preview = Preview.Builder().build()
        val analysis = ImageAnalysis.Builder()
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(
                            Size(1280, 720),
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                        ),
                    )
                    .build(),
            )
            .build()
        try {
            preview.setSurfaceProvider(s.previewView.surfaceProvider)
            analysis.setAnalyzer(s.executor) { image -> s.analyze(image) }
            s.provider = provider
            s.useCases = listOf(preview, analysis)
            s.registry.currentState = Lifecycle.State.RESUMED
            val camera = provider.bindToLifecycle(s, selector, preview, analysis)
            camera.cameraInfo.cameraState.observe(s) { state ->
                // Recoverable errors (camera in use, too many open) are retried by CameraX.
                if (state.error?.type == CameraState.ErrorType.CRITICAL) {
                    finish(s, Done.Failed(ErrorCodes.QR_CAMERA_FAILED))
                }
            }
        } catch (_: Exception) {
            finish(s, Done.Failed(ErrorCodes.QR_CAMERA_FAILED))
        }
    }

    /** From the analyzer thread, posted to the main thread. */
    private fun decoded(s: Session, outcome: QrDecoder.Outcome) {
        when (outcome) {
            is QrDecoder.Outcome.Text -> finish(s, Done.Scanned(outcome.text))
            QrDecoder.Outcome.TooLarge -> finish(s, Done.Failed(ErrorCodes.QR_TOO_LARGE))
        }
    }

    /** Replies once, then releases the camera and removes the scanner. */
    private fun finish(s: Session, done: Done) {
        if (session !== s) return
        session = null
        s.close()
        when (done) {
            is Done.Scanned -> s.result.success(mapOf("text" to done.text))
            Done.Cancelled -> s.result.success(null)
            is Done.Failed -> s.result.error(done.code, null, null)
        }
    }

    private enum class State { REQUESTING, OPEN, CLOSED }

    private sealed interface Done {
        /** Not a data class: `toString` must not print the token. */
        class Scanned(val text: String) : Done
        object Cancelled : Done
        class Failed(val code: String) : Done
    }

    private inner class Session(
        val host: Activity,
        val result: MethodChannel.Result,
    ) : LifecycleOwner {
        var state = State.REQUESTING
        val registry = LifecycleRegistry(this)
        override val lifecycle: Lifecycle get() = registry

        val executor: ExecutorService = Executors.newSingleThreadExecutor()
        var provider: ProcessCameraProvider? = null
        var useCases: List<UseCase> = emptyList()

        lateinit var previewView: PreviewView
        private var overlay: View? = null
        private var hidden: List<Pair<View, Int>> = emptyList()
        private var backCallback: Any? = null

        // Analyzer thread only.
        private val decoder = QrDecoder()
        private var frame = ByteArray(0)

        @Volatile
        private var found = false

        fun analyze(image: ImageProxy) {
            image.use {
                if (found) return
                val outcome = decodeFrame(it) ?: return
                found = true
                host.mainExecutor.execute { if (session === this) decoded(this, outcome) }
            }
        }

        private fun decodeFrame(image: ImageProxy): QrDecoder.Outcome? {
            val plane = image.planes.firstOrNull() ?: return null
            val width = image.width
            val height = image.height
            val buffer = plane.buffer
            return if (plane.pixelStride == 1) {
                val size = buffer.remaining()
                if (frame.size < size) frame = ByteArray(size)
                buffer.get(frame, 0, size)
                decoder.decode(frame, plane.rowStride, width, height)
            } else {
                val size = width * height
                if (frame.size < size) frame = ByteArray(size)
                for (y in 0 until height) {
                    for (x in 0 until width) {
                        frame[y * width + x] = buffer.get(y * plane.rowStride + x * plane.pixelStride)
                    }
                }
                decoder.decode(frame, width, width, height)
            }
        }

        fun showOverlay(onCancel: () -> Unit) {
            val window = host.window
            // The baseline already has it (MainActivity); set it again so the preview never
            // depends on Dart's `privacy.setSecure` state.
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            val content = host.findViewById<ViewGroup>(android.R.id.content)

            previewView = PreviewView(host).apply {
                implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                scaleType = PreviewView.ScaleType.FILL_CENTER
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            // docs/design/ui-style.md (Futuristic Minimalism, dark): dimmed surround, thin corner
            // marks in the one accent colour, plain type, outlined button, no shadow or glow.
            val mask = ScanMask(host, window = dp(WINDOW_DP).toFloat(), density = dp(1).toFloat())
            val hint = TextView(host).apply {
                text = "PC의 AGETTALK 화면에 표시된 QR 코드를 사각형 안에 비추세요."
                setTextColor(FOREGROUND)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                gravity = Gravity.CENTER
            }
            val cancel = Button(host).apply {
                text = "취소"
                isAllCaps = false
                setTextColor(FOREGROUND)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                stateListAnimator = null
                background = GradientDrawable().apply {
                    setColor(Color.TRANSPARENT)
                    setStroke(dp(1), FOREGROUND)
                    cornerRadius = dp(12).toFloat()
                }
                minWidth = dp(140)
                setPadding(dp(32), dp(12), dp(32), dp(12))
                setOnClickListener { onCancel() }
            }
            val bottom = LinearLayout(host).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                addView(hint, LinearLayout.LayoutParams(MATCH, WRAP))
                addView(
                    cancel,
                    LinearLayout.LayoutParams(WRAP, WRAP).apply { topMargin = dp(24) },
                )
            }
            val root = FrameLayout(host).apply {
                setBackgroundColor(BACKGROUND)
                // Touches never reach the Flutter view underneath.
                isClickable = true
                isFocusable = true
                keepScreenOn = true
                accessibilityPaneTitle = "QR 스캔"
                addView(previewView, FrameLayout.LayoutParams(MATCH, MATCH))
                addView(mask, FrameLayout.LayoutParams(MATCH, MATCH))
                addView(bottom, FrameLayout.LayoutParams(MATCH, WRAP, Gravity.BOTTOM))
            }
            fun pad(insets: WindowInsets) {
                val (left, right, bottomInset) = systemBars(insets)
                bottom.setPadding(left + dp(24), 0, right + dp(24), bottomInset + dp(24))
            }
            root.setOnApplyWindowInsetsListener { _, insets ->
                pad(insets)
                insets
            }
            bottom.setPadding(dp(24), 0, dp(24), dp(48))

            // Screen readers see only the scanner while it is open.
            hidden = (0 until content.childCount).map { content.getChildAt(it) }
                .map { it to it.importantForAccessibility }
            hidden.forEach { (v, _) ->
                v.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
            }
            content.addView(root, ViewGroup.LayoutParams(MATCH, MATCH))
            overlay = root
            root.post { root.rootWindowInsets?.let(::pad) }
            root.requestApplyInsets()

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                backCallback = BackCallbacks.register(host, onCancel)
            }
        }

        /** Idempotent. Releases the camera, the analyzer thread and the overlay. */
        fun close() {
            state = State.CLOSED
            found = true
            (useCases.firstOrNull { it is ImageAnalysis } as? ImageAnalysis)?.clearAnalyzer()
            try {
                provider?.unbind(*useCases.toTypedArray())
            } catch (_: Exception) {
                // Already released.
            }
            useCases = emptyList()
            provider = null
            if (registry.currentState.isAtLeast(Lifecycle.State.CREATED)) {
                registry.currentState = Lifecycle.State.DESTROYED
            }
            executor.shutdown()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                backCallback?.let { BackCallbacks.unregister(host, it) }
            }
            backCallback = null
            overlay?.let { (it.parent as? ViewGroup)?.removeView(it) }
            overlay = null
            hidden.forEach { (v, mode) -> v.importantForAccessibility = mode }
            hidden = emptyList()
        }

        private fun dp(value: Int): Int = TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            host.resources.displayMetrics,
        ).toInt()
    }

    /**
     * Dims everything outside a centred square [window] (px) and marks its corners with thin
     * lines. Decoration only: the whole frame is analysed, not just the window.
     */
    private class ScanMask(context: Context, private val window: Float, density: Float) :
        View(context) {
        private val scrim = Paint().apply { color = SCRIM }
        private val corners = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = ACCENT
            style = Paint.Style.STROKE
            strokeWidth = 2 * density
            strokeCap = Paint.Cap.SQUARE
        }
        private val arm = 28 * density
        private val outside = Path().apply { fillType = Path.FillType.EVEN_ODD }
        private val marks = Path()

        init {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }

        override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
            val side = minOf(window, w * 0.8f, h * 0.8f)
            val l = (w - side) / 2
            val t = (h - side) / 2
            val r = l + side
            val b = t + side
            outside.reset()
            outside.addRect(0f, 0f, w.toFloat(), h.toFloat(), Path.Direction.CW)
            outside.addRect(l, t, r, b, Path.Direction.CW)
            marks.reset()
            for ((x, y, dx, dy) in listOf(
                listOf(l, t, 1f, 1f),
                listOf(r, t, -1f, 1f),
                listOf(l, b, 1f, -1f),
                listOf(r, b, -1f, -1f),
            )) {
                marks.moveTo(x + dx * arm, y)
                marks.lineTo(x, y)
                marks.lineTo(x, y + dy * arm)
            }
        }

        override fun onDraw(canvas: Canvas) {
            canvas.drawPath(outside, scrim)
            canvas.drawPath(marks, corners)
        }
    }

    /** Back gestures on Android 13+, ahead of Flutter's own callback. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private object BackCallbacks {
        fun register(host: Activity, onBack: () -> Unit): Any {
            val callback = OnBackInvokedCallback { onBack() }
            host.onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_OVERLAY,
                callback,
            )
            return callback
        }

        fun unregister(host: Activity, callback: Any) {
            host.onBackInvokedDispatcher.unregisterOnBackInvokedCallback(
                callback as OnBackInvokedCallback,
            )
        }
    }

    private companion object {
        const val CAMERA = Manifest.permission.CAMERA

        /** Any value unused by Flutter plugins (the app has none that ask for permissions). */
        const val REQUEST_CODE = 0x4154
        const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
        const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT

        /** Side of the scan window. */
        const val WINDOW_DP = 240
        // docs/design/ui-style.md dark palette.
        const val BACKGROUND = 0xFF0A0C10.toInt()
        const val FOREGROUND = 0xFFE8EBF2.toInt()
        const val ACCENT = 0xFF6EA8FF.toInt()

        /** The background colour at 60 %, over the camera preview. */
        const val SCRIM = 0x990A0C10.toInt()

        /** Left, right and bottom system-bar and cutout insets. */
        fun systemBars(insets: WindowInsets): Triple<Int, Int, Int> =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val i = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                )
                Triple(i.left, i.right, i.bottom)
            } else {
                @Suppress("DEPRECATION")
                Triple(
                    insets.systemWindowInsetLeft,
                    insets.systemWindowInsetRight,
                    insets.systemWindowInsetBottom,
                )
            }
    }
}
