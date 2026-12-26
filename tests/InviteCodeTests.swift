// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage

@main
struct InviteCodeTests {
    static func main() {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])!
        // 363 to 1044 are lengths of real invites, for one device without a relay up to three with one.
        // 1700 is close to the most that fits.
        for length in [100, 363, 1044, 1700] {
            let invite = "kfs2" + String(String(repeating: "a2bcde34", count: length).prefix(length - 4))
            guard let image = InviteCode.image(invite, scale: 2),
                  let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
                fatalError("No QR for length \(invite.count)")
            }
            let features = detector.features(in: CIImage(cgImage: cg))
            guard let qr = features.first as? CIQRCodeFeature else { fatalError("QR not detected: \(invite.count)") }
            precondition(qr.messageString?.lowercased() == invite)
        }
        precondition(InviteCode.image("kfs2" + String(repeating: "a", count: 1750), scale: 2) == nil)
    }
}
