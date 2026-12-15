import AVFoundation
import Flutter
import Foundation
import ImageIO
import UIKit
import UniformTypeIdentifiers

/// Phone-side preparation of AI chat attachments (docs/design/attachments.md §6.3, owner decision §12.4).
///
/// 미검증 (Mac 빌드 필요): written without an Xcode build or a device run.
///
/// - `prepareImage(path, maxSide, quality)`: JPEG/HEIC/HEIF are decoded with the EXIF orientation
///   applied (`kCGImageSourceCreateThumbnailWithTransform`), scaled so the long edge is at most
///   `maxSide` (never enlarged) and written again as JPEG at `quality / 100` with no properties, so no
///   EXIF, GPS or other metadata is kept. PNG/GIF/WebP are left as they are.
///   Returns `{path, width, height, bytes, thumb}`; `thumb` is a JPEG with a long edge of 512, ≤ 64 KiB.
/// - `hasImage()`: whether the clipboard holds a picture (does not read it, so iOS does not ask).
/// - `pasteImage()`: the clipboard's picture written to `attach-prep`, `{path, name, bytes}`, or nil.
/// - `posterFrame(path)`: the first frame as a 512 px JPEG thumb (track transform applied) and the
///   duration in ms.
///
/// Only files inside the app's temporary or caches directory are read (image_picker and
/// file_selector copy there). Work runs on a background queue; nothing is logged.
final class MediaPrep {
  static let channelName = "io.initl.agettalk/media_prep"

  private static let thumbSide = 512
  private static let maxThumbBytes = 64 * 1024
  private static let thumbQualities: [CGFloat] = [0.8, 0.65, 0.5, 0.35]
  private static let maxAge: TimeInterval = 24 * 60 * 60
  private static let reencodeTypes: Set<String> = [
    "public.jpeg", "public.heic", "public.heif",
  ]

  private let channel: FlutterMethodChannel
  private let queue = DispatchQueue(label: "io.initl.agettalk.media_prep", qos: .userInitiated)

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: MediaPrep.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "cacheRoot" {
      // The root the Dart sweep may clean (known picker and attach-prep shapes only).
      result(NSTemporaryDirectory())
      return
    }
    if call.method == "hasImage" {
      result(UIPasteboard.general.hasImages)
      return
    }
    if call.method == "pasteImage" {
      // The pasteboard is read on the main thread; iOS may first ask the user to allow it.
      do {
        result(try MediaPrep.pasteImage())
      } catch {
        result(FlutterError(code: "media.failed", message: nil, details: nil))
      }
      return
    }
    let args = call.arguments as? [String: Any]
    guard let path = args?["path"] as? String, let url = MediaPrep.allowed(path) else {
      result(FlutterError(code: "media.invalid", message: nil, details: nil))
      return
    }
    switch call.method {
    case "prepareImage":
      let maxSide = args?["maxSide"] as? Int ?? 2048
      let quality = args?["quality"] as? Int ?? 85
      guard (64...8192).contains(maxSide), (1...100).contains(quality) else {
        result(FlutterError(code: "media.invalid", message: nil, details: nil))
        return
      }
      run(result) {
        try MediaPrep.prepareImage(url, original: path, maxSide: maxSide, quality: quality)
      }
    case "posterFrame":
      run(result) { try MediaPrep.posterFrame(url) }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func run(_ result: @escaping FlutterResult, _ work: @escaping () throws -> [String: Any]) {
    queue.async {
      let out: Any
      do {
        out = try work()
      } catch {
        out = FlutterError(
          code: error is TooLarge ? "media.dimensions" : "media.failed", message: nil, details: nil)
      }
      DispatchQueue.main.async { result(out) }
    }
  }

  private struct Failed: Error {}
  private struct TooLarge: Error {}

  /// The file, only if it is inside the app's temporary or caches directory.
  private static func allowed(_ path: String) -> URL? {
    let url = URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath()
    var roots = [FileManager.default.temporaryDirectory]
    if let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first {
      roots.append(caches)
    }
    for root in roots {
      let r = root.standardizedFileURL.resolvingSymlinksInPath().path
      if url.path.hasPrefix(r.hasSuffix("/") ? r : r + "/") { return url }
    }
    return nil
  }

  private static func outDir() throws -> URL {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent("attach-prep", isDirectory: true)
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    // Leftovers of earlier runs are removed after a day.
    let old = Date().addingTimeInterval(-maxAge)
    if let items = try? fm.contentsOfDirectory(
      at: dir, includingPropertiesForKeys: [.contentModificationDateKey])
    {
      for f in items {
        let d = (try? f.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
        if let d, d < old { try? fm.removeItem(at: f) }
      }
    }
    return dir
  }

  private static let pasteTypes: [(type: String, ext: String)] = [
    ("public.png", "png"), ("public.jpeg", "jpg"), ("public.heic", "heic"),
    ("com.compuserve.gif", "gif"), ("org.webmproject.webp", "webp"),
  ]

  /// The pasteboard's picture as a file: its own bytes where the type is one that can be sent,
  /// else as PNG. Nil if there is no picture.
  private static func pasteImage() throws -> [String: Any]? {
    let board = UIPasteboard.general
    var found: (data: Data, ext: String)?
    for t in pasteTypes {
      if let d = board.data(forPasteboardType: t.type), !d.isEmpty {
        found = (d, t.ext)
        break
      }
    }
    if found == nil, let d = board.image?.pngData() { found = (d, "png") }
    guard let found else { return nil }
    let dest = try outDir().appendingPathComponent(UUID().uuidString + "." + found.ext)
    try found.data.write(to: dest)
    return ["path": dest.path, "name": "clipboard." + found.ext, "bytes": found.data.count]
  }

  private static func prepareImage(
    _ url: URL, original: String, maxSide: Int, quality: Int
  ) throws -> [String: Any] {
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
      let type = CGImageSourceGetType(src) as String?,
      let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
      var w = props[kCGImagePropertyPixelWidth] as? Int,
      var h = props[kCGImagePropertyPixelHeight] as? Int
    else { throw Failed() }
    // Orientation 5–8 swaps the sides.
    if let o = props[kCGImagePropertyOrientation] as? Int, (5...8).contains(o) { swap(&w, &h) }
    // Originals the Bridge would refuse (over 8192 px or 24 MP) are refused before any decode.
    if !reencodeTypes.contains(type), w > 8192 || h > 8192 || w * h > 24_000_000 { throw TooLarge() }
    // Never enlarged: a picture smaller than 512 px keeps its own size.
    let thumb = scaled(src, side: min(thumbSide, max(w, h))).flatMap(jpegThumb)
    guard reencodeTypes.contains(type) else {
      let size = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int ?? 0
      // The caller's own string: the resolved one (no /private) would look like a new file.
      var out: [String: Any] = ["path": original, "width": w, "height": h, "bytes": size]
      if let thumb { out["thumb"] = FlutterStandardTypedData(bytes: thumb) }
      return out
    }
    guard let image = scaled(src, side: min(maxSide, max(w, h))) else { throw Failed() }
    let dest = try outDir().appendingPathComponent(UUID().uuidString + ".jpg")
    guard
      let d = CGImageDestinationCreateWithURL(
        dest as CFURL, UTType.jpeg.identifier as CFString, 1, nil)
    else { throw Failed() }
    // Only the quality: no EXIF, GPS, TIFF or maker dictionaries are copied.
    let options = [kCGImageDestinationLossyCompressionQuality: CGFloat(quality) / 100] as CFDictionary
    CGImageDestinationAddImage(d, image, options)
    guard CGImageDestinationFinalize(d) else { throw Failed() }
    let size = try FileManager.default.attributesOfItem(atPath: dest.path)[.size] as? Int ?? 0
    var out: [String: Any] = [
      "path": dest.path, "width": image.width, "height": image.height, "bytes": size,
    ]
    if let thumb { out["thumb"] = FlutterStandardTypedData(bytes: thumb) }
    return out
  }

  /// Decoded with the orientation applied and the long edge at most `side` (never enlarged).
  private static func scaled(_ src: CGImageSource, side: Int) -> CGImage? {
    let options: [CFString: Any] = [
      kCGImageSourceCreateThumbnailFromImageAlways: true,
      kCGImageSourceCreateThumbnailWithTransform: true,
      kCGImageSourceThumbnailMaxPixelSize: side,
      kCGImageSourceShouldCacheImmediately: true,
    ]
    return CGImageSourceCreateThumbnailAtIndex(src, 0, options as CFDictionary)
  }

  private static func posterFrame(_ url: URL) throws -> [String: Any] {
    let asset = AVURLAsset(url: url)
    let gen = AVAssetImageGenerator(asset: asset)
    gen.appliesPreferredTrackTransform = true
    gen.maximumSize = CGSize(width: thumbSide, height: thumbSide)
    var out: [String: Any] = [:]
    let seconds = CMTimeGetSeconds(asset.duration)
    if seconds.isFinite, seconds > 0 { out["durationMs"] = Int(seconds * 1000) }
    if let frame = try? gen.copyCGImage(at: .zero, actualTime: nil), let t = jpegThumb(frame) {
      out["thumb"] = FlutterStandardTypedData(bytes: t)
    }
    return out
  }

  /// A JPEG of at most 64 KiB (lowering quality, then halving the size), or nil.
  private static func jpegThumb(_ image: CGImage) -> Data? {
    var current: CGImage? = image
    while let img = current, max(img.width, img.height) >= 128 {
      for q in thumbQualities {
        if let data = encode(img, quality: q), data.count <= maxThumbBytes { return data }
      }
      current = half(img)
    }
    return nil
  }

  private static func encode(_ image: CGImage, quality: CGFloat) -> Data? {
    let data = NSMutableData()
    guard
      let d = CGImageDestinationCreateWithData(
        data as CFMutableData, UTType.jpeg.identifier as CFString, 1, nil)
    else { return nil }
    CGImageDestinationAddImage(
      d, image, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
    return CGImageDestinationFinalize(d) ? data as Data : nil
  }

  private static func half(_ image: CGImage) -> CGImage? {
    let w = max(1, image.width / 2)
    let h = max(1, image.height / 2)
    guard
      let ctx = CGContext(
        data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)
    else { return nil }
    ctx.interpolationQuality = .high
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
    return ctx.makeImage()
  }
}
