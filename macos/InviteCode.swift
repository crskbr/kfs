// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage

struct InviteCode {
    static let maxModules = 85

    static func image(_ invite: String, scale: CGFloat) -> NSImage? {
        guard scale > 0, invite.utf8.count <= 656, let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(invite.uppercased().utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let code = filter.outputImage else { return nil }
        let modules = Int(code.extent.width)
        guard modules > 0, modules <= maxModules else { return nil }
        let pixelsPerModule = Int(300 * scale) / (modules + 8)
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
}
