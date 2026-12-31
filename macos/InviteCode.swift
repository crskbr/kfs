// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage
import Vision

/// An invite or public address as a QR code. It is in capitals, which QR codes store more
/// compactly than small letters, so whoever scans it has to turn it back.
enum InviteCode {
    /// Fits the invite sheet.
    private static let width: CGFloat = 380
    /// More would make the squares smaller than 3 points, too small for a phone to read
    /// from a screen. This is enough for three devices with several addresses each.
    private static let maxModules = 115

    static func image(_ invite: String, scale: CGFloat) -> NSImage? {
        guard scale > 0, let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(invite.uppercased().utf8), forKey: "inputMessage")
        // A screen is neither dirty nor torn, so larger squares help more than redundancy.
        filter.setValue("L", forKey: "inputCorrectionLevel")
        guard let code = filter.outputImage else { return nil }
        let modules = Int(code.extent.width)
        guard modules > 0, modules <= maxModules else { return nil }
        let pixelsPerModule = Int(width * scale) / (modules + 8)
        guard pixelsPerModule >= 1 else { return nil }
        let side = (modules + 8) * pixelsPerModule
        guard let context = CGContext(data: nil, width: side, height: side, bitsPerComponent: 8,
                                      bytesPerRow: 0, space: CGColorSpaceCreateDeviceGray(),
                                      bitmapInfo: CGImageAlphaInfo.none.rawValue),
              let qr = CIContext().createCGImage(code, from: code.extent) else { return nil }
        context.setFillColor(gray: 1, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: side, height: side))
        context.interpolationQuality = .none
        let margin = 4 * pixelsPerModule
        context.draw(qr, in: CGRect(x: margin, y: margin, width: modules * pixelsPerModule, height: modules * pixelsPerModule))
        guard let result = context.makeImage() else { return nil }
        return NSImage(cgImage: result, size: NSSize(width: CGFloat(side) / scale, height: CGFloat(side) / scale))
    }

    /// The invite or address in a scanned QR code, or nil if it is not one. 4296 is the most a QR code holds.
    static func invite(from scanned: String) -> String? {
        ticket(from: scanned, maxLength: 4296)
    }

    /// A pasted or scanned public address or invite, normalized to lowercase, or nil if invalid.
    static func address(from value: String) -> String? {
        ticket(from: value, maxLength: 16384)
    }

    private static func ticket(from raw: String, maxLength: Int) -> String? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard text.utf8.count <= maxLength, text.hasPrefix("puddle2") else { return nil }
        let body = text.dropFirst("puddle2".count)
        guard !body.isEmpty, body.allSatisfy({ ($0 >= "a" && $0 <= "z") || ($0 >= "2" && $0 <= "7") }) else { return nil }
        return text
    }

    /// The contents of the QR codes in a picture.
    static func read(_ picture: VNImageRequestHandler) -> [String] {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try? picture.perform([request])
        return (request.results ?? []).compactMap(\.payloadStringValue)
    }
}
