package io.initl.agettalk

import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.initl.agettalk.security.SecurityChannels

class MainActivity : FlutterActivity() {
    private var securityChannels: SecurityChannels? = null
    private var mediaPrep: MediaPrep? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before the first frame: no screenshots, screen recording or recents thumbnail of any
        // screen (see SecurityChannels.setSecure).
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        securityChannels = SecurityChannels(
            applicationContext,
            flutterEngine.dartExecutor.binaryMessenger,
            this,
        )
        // Attachments: re-encode photos (no metadata) and video poster frames (attachments.md §6.3).
        mediaPrep = MediaPrep(applicationContext, flutterEngine.dartExecutor.binaryMessenger)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        securityChannels?.onWindowFocusChanged(hasFocus)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        if (securityChannels?.onRequestPermissionsResult(requestCode, grantResults) == true) return
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    override fun onStop() {
        // A QR scan never outlives the screen: the camera is released and, on return, Flutter's
        // lock screen is not hidden under the scanner.
        securityChannels?.onStop()
        super.onStop()
    }

    @Deprecated("Still called on Android 12L and older, and without back callbacks")
    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (securityChannels?.onBackPressed() == true) return
        super.onBackPressed()
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        securityChannels?.dispose()
        securityChannels = null
        mediaPrep?.dispose()
        mediaPrep = null
        super.cleanUpFlutterEngine(flutterEngine)
    }
}
