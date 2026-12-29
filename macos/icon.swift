// SPDX-License-Identifier: MPL-2.0
// Usage: icon <mascot.png> <output.iconset> <resources folder>. Draws the app icon at every
// size, and the menu bar icon.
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

// The menu bar icon is the mascot's outlines in one color, like the system's icons, so macOS can
// tint it for a light or dark menu bar. The part of the picture with the mascot in it, measured
// from the bottom left, leaves out most of the lines under it.
let full = mascot.size
let part = NSRect(x: full.width * 0.06, y: full.height * 0.1, width: full.width * 0.91, height: full.height * 0.87)
let points = (18 * part.width / part.height).rounded()
// Worked out at 8 pixels a point, then averaged down.
let fine = 8
let w = Int(points) * fine, h = 18 * fine
let drawn = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8, samplesPerPixel: 4,
    hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: w * 4, bitsPerPixel: 32)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: drawn)
NSGraphicsContext.current!.imageInterpolation = .high
mascot.draw(in: NSRect(x: 0, y: 0, width: w, height: h), from: part, operation: .copy, fraction: 1)
NSGraphicsContext.current = nil
let pixels = drawn.bitmapData!
var shape = [Bool](repeating: false, count: w * h)
var lines = [Bool](repeating: false, count: w * h)
for i in 0..<(w * h) {
    // Colors are premultiplied, so dark ink is opaque and has little color.
    let alpha = Int(pixels[i * 4 + 3])
    let light = (30 * Int(pixels[i * 4]) + 59 * Int(pixels[i * 4 + 1]) + 11 * Int(pixels[i * 4 + 2])) / 100
    shape[i] = alpha > 128
    lines[i] = alpha - light > 128
}

// Grows (or shrinks) a mask by a square of `r` pixels each way.
func grow(_ mask: [Bool], _ r: Int, shrink: Bool = false) -> [Bool] {
    var result = mask
    for (dx, dy) in [(1, 0), (0, 1)] {
        let from = result
        for y in 0..<h {
            for x in 0..<w {
                var any = false
                for d in -r...r {
                    let nx = x + d * dx, ny = y + d * dy
                    let set = nx >= 0 && nx < w && ny >= 0 && ny < h && from[ny * w + nx]
                    if set != shrink { any = true; break }
                }
                result[y * w + x] = any != shrink
            }
        }
    }
    return result
}

// The biggest connected piece of a mask: the mascot, without the lines under it.
func biggest(_ mask: [Bool]) -> [Bool] {
    var piece = [Int](repeating: -1, count: w * h)
    var best = -1, bestSize = 0, count = 0
    for start in 0..<(w * h) where mask[start] && piece[start] < 0 {
        var stack = [start], size = 0
        piece[start] = count
        while let p = stack.popLast() {
            size += 1
            let x = p % w, y = p / w
            for (nx, ny) in [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)] where nx >= 0 && nx < w && ny >= 0 && ny < h {
                let q = ny * w + nx
                if mask[q] && piece[q] < 0 { piece[q] = count; stack.append(q) }
            }
        }
        if size > bestSize { bestSize = size; best = count }
        count += 1
    }
    return piece.map { $0 == best }
}

let body = biggest(grow(grow(shape, 2), 2, shrink: true))
// Thickened to about the weight of the system's icons.
let outline = grow(zip(lines, body).map { $0 && $1 }, 2)
for scale in [1, 2] {
    let step = fine / scale
    let ow = w / step, oh = h / step
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: ow, pixelsHigh: oh, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: ow * 4, bitsPerPixel: 32)!
    let out = rep.bitmapData!
    for y in 0..<oh {
        for x in 0..<ow {
            var covered = 0
            for sy in 0..<step {
                for sx in 0..<step where outline[(y * step + sy) * w + x * step + sx] { covered += 1 }
            }
            out[(y * ow + x) * 4 + 3] = UInt8(255 * covered / (step * step))
        }
    }
    // A name ending in Template tells macOS to color the image to suit the menu bar.
    let name = "MenuBarTemplate\(scale == 2 ? "@2x" : "").png"
    try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[3]).appendingPathComponent(name))
}
