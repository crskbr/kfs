// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage
import Vision

@main
struct InviteCodeTests {
    static func main() {
        precondition(InviteCode.inputKind(" KFS2abc ") == .ticket)
        precondition(InviteCode.inputKind("example.org") == .domain)
        precondition(InviteCode.inputKind("example.org pool admin") == .domain)
        precondition(InviteCode.inputKind("kfs2.example.org") == .domain)
        precondition(InviteCode.inputKind("kfs2.example.org pool admin") == .domain)
        precondition(InviteCode.invite(from: "KFS2ABC234") == "kfs2abc234")
        precondition(InviteCode.invite(from: " \nKFS2ABC234\t") == "kfs2abc234")
        precondition(InviteCode.invite(from: "nopeabc") == nil)
        precondition(InviteCode.invite(from: "kfs2abc1") == nil)
        precondition(InviteCode.invite(from: "kfs2") == nil)
        precondition(InviteCode.invite(from: "kfs2" + String(repeating: "a", count: 4293)) == nil)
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
            // The way the Mac's scanner reads it.
            precondition(InviteCode.read(VNImageRequestHandler(cgImage: cg)).compactMap(InviteCode.invite) == [invite])
        }
        precondition(InviteCode.image("kfs2" + String(repeating: "a", count: 1750), scale: 2) == nil)
    }
}
