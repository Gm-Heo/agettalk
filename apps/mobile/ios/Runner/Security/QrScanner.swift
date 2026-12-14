// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import AVFoundation
import UIKit

/// `qr.scan` and `qr.cancel`: one camera scan for the pairing QR code (Kotlin `QrScanner`).
/// AVFoundation metadata output only; no third-party code. Main thread only.
///
/// - The scanner is a view added to the app's own window above the Flutter view, not a presented
///   view controller: Flutter's view controller never disappears, so its lifecycle does not change
///   and the app does not lock. It is inserted below `PrivacyShield`'s cover, and later covers
///   are added on top, so the app-switcher blur and the screen-capture cover (Dart keeps
///   `privacy.setSecure` on while scanning) also hide the camera preview.
/// - Replies once: `.scanned(text)`, `.cancelled` (button, VoiceOver escape, `qr.cancel`, or the
///   app entering the background), or `.failed(code)`: `qr.no_camera`,
///   `qr.permission_permanently_denied` (iOS asks only once; after that only Settings can allow
///   it), `qr.camera_failed`, `qr.too_large`. A second scan while one is running is `busy`.
/// - Only QR codes are read. The text holds a one-time pairing token: it goes only into the reply,
///   and is never logged, stored or copied.
final class QrScanner: NSObject, AVCaptureMetadataOutputObjectsDelegate {
  /// Must match `ProtocolLimits.maxQrPayloadBytes` in `lib/protocol/limits.dart`.
  static let maxPayloadBytes = 4 * 1024

  enum Outcome {
    case scanned(String)
    case cancelled
    case failed(String)
  }

  private var pending: ((Outcome) -> Void)?
  /// Bumped per scan, so a late permission answer for an earlier scan does nothing.
  private var generation = 0
  private var session: AVCaptureSession?
  private var output: AVCaptureMetadataOutput?
  private var overlay: QrScannerView?
  private var observers: [NSObjectProtocol] = []
  private let sessionQueue = DispatchQueue(label: "io.initl.agettalk.qr")

  func scan(_ done: @escaping (Outcome) -> Void) throws {
    guard pending == nil else { throw SecurityError(ErrorCodes.busy) }
    pending = done
    generation += 1
    let current = generation
    // Leaving the app ends the scan and releases the camera.
    observers.append(
      NotificationCenter.default.addObserver(
        forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main
      ) { [weak self] _ in
        self?.cancel()
      })
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      open()
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        DispatchQueue.main.async { [weak self] in
          guard let self, self.generation == current, self.pending != nil else { return }
          if granted {
            self.open()
          } else {
            self.finish(.failed(ErrorCodes.qrPermissionPermanentlyDenied))
          }
        }
      }
    case .denied, .restricted:
      finish(.failed(ErrorCodes.qrPermissionPermanentlyDenied))
    @unknown default:
      finish(.failed(ErrorCodes.qrPermissionPermanentlyDenied))
    }
  }

  /// `qr.cancel`: ends the scan in progress, if any.
  func cancel() {
    finish(.cancelled)
  }

  private func open() {
    guard
      let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
        ?? AVCaptureDevice.default(for: .video)
    else {
      finish(.failed(ErrorCodes.qrNoCamera))
      return
    }
    guard let window = Self.foregroundWindow() else {
      finish(.failed(ErrorCodes.internalError))
      return
    }
    let session = AVCaptureSession()
    let output = AVCaptureMetadataOutput()
    do {
      let input = try AVCaptureDeviceInput(device: device)
      guard session.canAddInput(input) else { throw SecurityError(ErrorCodes.qrCameraFailed) }
      session.addInput(input)
      guard session.canAddOutput(output) else { throw SecurityError(ErrorCodes.qrCameraFailed) }
      session.addOutput(output)
      // Only QR codes; other barcodes are never reported.
      guard output.availableMetadataObjectTypes.contains(.qr) else {
        throw SecurityError(ErrorCodes.qrCameraFailed)
      }
      output.metadataObjectTypes = [.qr]
      output.setMetadataObjectsDelegate(self, queue: .main)
    } catch {
      finish(.failed(ErrorCodes.qrCameraFailed))
      return
    }
    self.session = session
    self.output = output
    observers.append(
      NotificationCenter.default.addObserver(
        forName: .AVCaptureSessionRuntimeError, object: session, queue: .main
      ) { [weak self] _ in
        guard let self, self.session === session else { return }
        self.finish(.failed(ErrorCodes.qrCameraFailed))
      })

    let view = QrScannerView(session: session) { [weak self] in self?.cancel() }
    view.frame = window.bounds
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    if let cover = window.viewWithTag(PrivacyShield.coverTag) {
      window.insertSubview(view, belowSubview: cover)
    } else {
      window.addSubview(view)
    }
    overlay = view
    UIAccessibility.post(notification: .screenChanged, argument: view)
    sessionQueue.async { session.startRunning() }
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard pending != nil, output === self.output else { return }
    for case let code as AVMetadataMachineReadableCodeObject in metadataObjects where code.type == .qr {
      guard let text = code.stringValue, !text.isEmpty else { continue }
      if text.utf8.count > Self.maxPayloadBytes {
        finish(.failed(ErrorCodes.qrTooLarge))
      } else {
        finish(.scanned(text))
      }
      return
    }
  }

  /// Replies once, then releases the camera and removes the scanner.
  private func finish(_ outcome: Outcome) {
    guard let done = pending else { return }
    pending = nil
    for observer in observers {
      NotificationCenter.default.removeObserver(observer)
    }
    observers = []
    output?.setMetadataObjectsDelegate(nil, queue: nil)
    output = nil
    if let session {
      sessionQueue.async { session.stopRunning() }
    }
    session = nil
    overlay?.removeFromSuperview()
    overlay = nil
    done(outcome)
  }

  private static func foregroundWindow() -> UIWindow? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
    return scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first
  }
}

/// Full-screen camera preview in the app's Futuristic Minimalism style (docs/design/ui-style.md,
/// dark palette; same look as Android): a dimmed surround with thin corner marks in the one accent
/// colour around a centred square, a plain hint and an outlined cancel button. No shadow or glow.
/// The marks are decoration only; the whole frame is read.
final class QrScannerView: UIView {
  private static let window: CGFloat = 240
  private static let arm: CGFloat = 28
  private static let background = UIColor(red: 0x0A / 255, green: 0x0C / 255, blue: 0x10 / 255, alpha: 1)
  private static let foreground = UIColor(red: 0xE8 / 255, green: 0xEB / 255, blue: 0xF2 / 255, alpha: 1)
  private static let accent = UIColor(red: 0x6E / 255, green: 0xA8 / 255, blue: 0xFF / 255, alpha: 1)

  private let previewLayer: AVCaptureVideoPreviewLayer
  private let scrim = CAShapeLayer()
  private let corners = CAShapeLayer()
  private let onCancel: () -> Void

  init(session: AVCaptureSession, onCancel: @escaping () -> Void) {
    previewLayer = AVCaptureVideoPreviewLayer(session: session)
    self.onCancel = onCancel
    super.init(frame: .zero)
    backgroundColor = Self.background
    previewLayer.videoGravity = .resizeAspectFill
    layer.addSublayer(previewLayer)
    scrim.fillRule = .evenOdd
    scrim.fillColor = Self.background.withAlphaComponent(0.6).cgColor
    layer.addSublayer(scrim)
    corners.fillColor = nil
    corners.strokeColor = Self.accent.cgColor
    corners.lineWidth = 2
    corners.lineCap = .square
    layer.addSublayer(corners)
    // VoiceOver sees only the scanner, not the Flutter view underneath.
    accessibilityViewIsModal = true

    let hint = UILabel()
    hint.text = "PC의 AGETTALK 화면에 표시된 QR 코드를 사각형 안에 비추세요."
    hint.textColor = Self.foreground
    hint.font = UIFont.preferredFont(forTextStyle: .subheadline)
    hint.adjustsFontForContentSizeCategory = true
    hint.numberOfLines = 0
    hint.textAlignment = .center

    var config = UIButton.Configuration.plain()
    config.title = "취소"
    config.baseForegroundColor = Self.foreground
    config.contentInsets = NSDirectionalEdgeInsets(top: 12, leading: 32, bottom: 12, trailing: 32)
    config.background.strokeColor = Self.foreground
    config.background.strokeWidth = 1
    config.background.cornerRadius = 12
    let cancel = UIButton(configuration: config)
    cancel.addAction(UIAction { [weak self] _ in self?.onCancel() }, for: .touchUpInside)

    let stack = UIStackView(arrangedSubviews: [hint, cancel])
    stack.axis = .vertical
    stack.alignment = .center
    stack.spacing = 24
    stack.translatesAutoresizingMaskIntoConstraints = false
    addSubview(stack)

    let guide = safeAreaLayoutGuide
    NSLayoutConstraint.activate([
      stack.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 24),
      stack.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -24),
      stack.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -24),
      hint.widthAnchor.constraint(equalTo: stack.widthAnchor),
      cancel.widthAnchor.constraint(greaterThanOrEqualToConstant: 140),
    ])
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) {
    fatalError("not used")
  }

  override func layoutSubviews() {
    super.layoutSubviews()
    previewLayer.frame = bounds
    let side = min(Self.window, bounds.width * 0.8, bounds.height * 0.8)
    let square = CGRect(
      x: (bounds.width - side) / 2, y: (bounds.height - side) / 2, width: side, height: side)
    let outside = UIBezierPath(rect: bounds)
    outside.append(UIBezierPath(rect: square))
    scrim.frame = bounds
    scrim.path = outside.cgPath
    let marks = UIBezierPath()
    let arm = Self.arm
    for (x, y, dx, dy) in [
      (square.minX, square.minY, arm, arm), (square.maxX, square.minY, -arm, arm),
      (square.minX, square.maxY, arm, -arm), (square.maxX, square.maxY, -arm, -arm),
    ] {
      marks.move(to: CGPoint(x: x + dx, y: y))
      marks.addLine(to: CGPoint(x: x, y: y))
      marks.addLine(to: CGPoint(x: x, y: y + dy))
    }
    corners.frame = bounds
    corners.path = marks.cgPath
    updateOrientation()
  }

  /// Two-finger Z (VoiceOver) cancels, like the button.
  override func accessibilityPerformEscape() -> Bool {
    onCancel()
    return true
  }

  /// The preview follows the interface orientation (the app allows landscape). QR decoding does
  /// not depend on it.
  private func updateOrientation() {
    guard let connection = previewLayer.connection else { return }
    let orientation = window?.windowScene?.interfaceOrientation ?? .portrait
    if #available(iOS 17.0, *) {
      let angle: CGFloat
      switch orientation {
      case .landscapeLeft: angle = 180
      case .landscapeRight: angle = 0
      case .portraitUpsideDown: angle = 270
      default: angle = 90
      }
      if connection.isVideoRotationAngleSupported(angle) {
        connection.videoRotationAngle = angle
      }
    } else {
      let videoOrientation: AVCaptureVideoOrientation
      switch orientation {
      case .landscapeLeft: videoOrientation = .landscapeLeft
      case .landscapeRight: videoOrientation = .landscapeRight
      case .portraitUpsideDown: videoOrientation = .portraitUpsideDown
      default: videoOrientation = .portrait
      }
      if connection.isVideoOrientationSupported {
        connection.videoOrientation = videoOrientation
      }
    }
  }
}
