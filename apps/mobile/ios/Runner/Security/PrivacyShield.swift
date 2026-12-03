// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import UIKit

/// Hides app content from the app-switcher snapshot, and (in secure mode) from screen recording
/// and mirroring. Main thread only.
///
/// - `privacy.setSnapshotBlur {enabled}` (on by default): when a scene is about to deactivate,
///   every window of it is covered with a blur before iOS takes the snapshot, and uncovered when
///   it becomes active again.
/// - `privacy.setSecure {enabled}` (the iOS counterpart of Android `FLAG_SECURE`) also covers
///   windows while their screen is being captured (recording, AirPlay mirroring). iOS has no way
///   to block screenshots; that remains a known gap (see AGETTALK_IOS_NOTES.md).
///
/// Uses `UIScene` notifications instead of overriding `FlutterSceneDelegate` methods: that class
/// implements the lifecycle callbacks without declaring them, so a Swift override would silently
/// replace Flutter's own forwarding.
final class PrivacyShield {
  static let shared = PrivacyShield()

  /// Also read by `QrScanner`, which puts its view below the cover.
  static let coverTag = 0x4147_544b  // "AGTK"
  private var installed = false
  private var secure = false
  private var snapshotBlur = true

  func install() {
    guard !installed else { return }
    installed = true
    let center = NotificationCenter.default
    center.addObserver(
      forName: UIScene.willDeactivateNotification, object: nil, queue: .main
    ) { [weak self] note in
      guard let self, let scene = note.object as? UIWindowScene else { return }
      if self.snapshotBlur { self.cover(scene) }
    }
    center.addObserver(
      forName: UIScene.didActivateNotification, object: nil, queue: .main
    ) { [weak self] note in
      guard let scene = note.object as? UIWindowScene else { return }
      self?.refresh(scene)
    }
    center.addObserver(
      forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main
    ) { [weak self] _ in
      self?.refreshAll()
    }
  }

  /// `privacy.setSecure`.
  func setSecure(_ on: Bool) {
    secure = on
    refreshAll()
  }

  /// `privacy.setSnapshotBlur`.
  func setSnapshotBlur(_ on: Bool) {
    snapshotBlur = on
    refreshAll()
  }

  private func refreshAll() {
    for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
      if scene.activationState == .foregroundActive || !snapshotBlur {
        refresh(scene)
      } else {
        cover(scene)
      }
    }
  }

  /// Covered only while capture is going on in secure mode.
  private func refresh(_ scene: UIWindowScene) {
    if secure && scene.screen.isCaptured {
      cover(scene)
    } else {
      uncover(scene)
    }
  }

  private func cover(_ scene: UIWindowScene) {
    for window in scene.windows where window.viewWithTag(Self.coverTag) == nil {
      let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
      blur.contentView.backgroundColor = UIColor.systemBackground.withAlphaComponent(0.6)
      blur.frame = window.bounds
      blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      blur.tag = Self.coverTag
      window.addSubview(blur)
    }
  }

  private func uncover(_ scene: UIWindowScene) {
    for window in scene.windows {
      window.viewWithTag(Self.coverTag)?.removeFromSuperview()
    }
  }
}

/// Copies of remote text (terminal output, paths): `clipboard.copySensitive` and
/// `clipboard.clearOwn`. Main thread only.
///
/// The item is `.localOnly` (never sent to other devices by Universal Clipboard) and expires after
/// the given time. [clearOwn] clears the pasteboard only if nothing else was copied since (the
/// `changeCount` still matches), so it never wipes what the user copied in another app. Neither
/// method reads the pasteboard, which would show the iOS 14+ paste banner.
enum SensitivePasteboard {
  static let maxExpiry: TimeInterval = 600
  private static var ownChangeCount: Int?

  static func copy(_ text: String, expiry: TimeInterval) {
    let board = UIPasteboard.general
    board.setItems(
      [["public.utf8-plain-text": text]],
      options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(expiry)])
    ownChangeCount = board.changeCount
  }

  static func clearOwn() {
    defer { ownChangeCount = nil }
    let board = UIPasteboard.general
    guard let own = ownChangeCount, board.changeCount == own else { return }
    board.setItems([], options: [:])
  }
}
