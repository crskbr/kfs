// SPDX-License-Identifier: MPL-2.0
// Usage: icon <mascot.png> <output.iconset>. Draws the app icon at every size.
import AppKit

let mascot = NSImage(contentsOfFile: CommandLine.arguments[1])!
let out = URL(fileURLWithPath: CommandLine.arguments[2])
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let px = CGFloat(points * scale)
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: Int(px), pixelsHigh: Int(px), bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        NSGraphicsContext.current!.imageInterpolation = .high
        let tile = NSRect(x: px * 0.1, y: px * 0.1, width: px * 0.8, height: px * 0.8)
        let shape = NSBezierPath(roundedRect: tile, xRadius: px * 0.18, yRadius: px * 0.18)
        NSColor(red: 1, green: 0.95, blue: 0.84, alpha: 1).setFill()
        shape.fill()
        shape.addClip()
        let width = tile.width * 0.94
        let height = width * mascot.size.height / mascot.size.width
        mascot.draw(in: NSRect(x: tile.midX - width / 2, y: tile.midY - height / 2, width: width, height: height))
        let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
        try rep.representation(using: .png, properties: [:])!.write(to: out.appendingPathComponent(name))
    }
}
