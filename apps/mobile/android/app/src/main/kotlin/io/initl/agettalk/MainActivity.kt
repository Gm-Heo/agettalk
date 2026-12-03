package io.initl.agettalk

import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.initl.agettalk.security.SecurityChannels

class MainActivity : FlutterActivity() {
    private var securityChannels: SecurityChannels? = null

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
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        securityChannels?.onWindowFocusChanged(hasFocus)
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        securityChannels?.dispose()
        securityChannels = null
        super.cleanUpFlutterEngine(flutterEngine)
    }
}
