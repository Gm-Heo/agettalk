import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  /// Native security channels (`io.initl.agettalk/security`, `io.initl.agettalk/ws_events`).
  /// 미검증 (Mac 빌드 필요).
  private var securityChannels: SecurityChannels?
  /// 첨부 준비(`io.initl.agettalk/media_prep`). 미검증 (Mac 빌드 필요).
  private var mediaPrep: MediaPrep?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    PrivacyShield.shared.install()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    securityChannels = SecurityChannels(messenger: engineBridge.applicationRegistrar.messenger())
    mediaPrep = MediaPrep(messenger: engineBridge.applicationRegistrar.messenger())
  }
}
