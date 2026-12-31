// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreImage
import Vision

@main
struct InviteCodeTests {
    static func main() {
        precondition(InviteCode.inputKind(" PUDDLE2abc ") == .ticket)
        precondition(InviteCode.inputKind("example.org") == .domain)
        precondition(InviteCode.inputKind("example.org pool admin") == .domain)
        precondition(InviteCode.inputKind("puddle2.example.org") == .domain)
        precondition(InviteCode.inputKind("puddle2.example.org pool admin") == .domain)
        precondition(InviteCode.invite(from: "PUDDLE2ABC234") == "puddle2abc234")
        precondition(InviteCode.invite(from: " \nPUDDLE2ABC234\t") == "puddle2abc234")
        precondition(InviteCode.invite(from: "nopeabc") == nil)
        precondition(InviteCode.invite(from: "puddle2abc1") == nil)
        precondition(InviteCode.invite(from: "puddle2") == nil)
        precondition(InviteCode.invite(from: "puddle2" + String(repeating: "a", count: 4290)) == nil)
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])!
        // 363 to 1044 are lengths of real invites, for one device without a relay up to three with one.
        // 1700 is close to the most that fits.
        for length in [100, 363, 1044, 1700] {
            let invite = "puddle2" + String(String(repeating: "a2bcde34", count: length).prefix(length - 7))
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
        precondition(InviteCode.image("puddle2" + String(repeating: "a", count: 1750), scale: 2) == nil)
    }
}
