// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage

@main
struct InviteCodeTests {
    static func main() {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])!
        for length in [100, 300, 656] {
            let invite = "kfs2" + String(String(repeating: "a2bcde34", count: length).prefix(length - 4))
            guard let image = InviteCode.image(invite, scale: 2),
                  let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
                fatalError("No QR for length \(invite.count)")
            }
            let features = detector.features(in: CIImage(cgImage: cg))
            guard let qr = features.first as? CIQRCodeFeature else { fatalError("QR not detected: \(invite.count)") }
            precondition(qr.messageString?.lowercased() == invite)
        }
        precondition(InviteCode.image("kfs2" + String(repeating: "a", count: 653), scale: 2) == nil)
    }
}
