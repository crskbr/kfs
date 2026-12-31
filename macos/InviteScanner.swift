// SPDX-License-Identifier: MPL-2.0
import AVFoundation
import AppKit
import SwiftUI
import Vision

/// Reads an invite's QR code with the Mac's camera, which runs only while this is open.
struct InviteScanner: View {
    @Environment(\.dismiss) private var dismiss
    let onScan: (String) -> Void
    @LocalState private var scanner: CameraScanner?
    @LocalState private var note: String?
    @LocalState private var problem: String?
    @LocalState private var denied = false
    @LocalState private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Scan an Invite").font(.title3.bold())
            Group {
                if let problem {
                    Text(problem).multilineTextAlignment(.center).padding()
                } else if let scanner {
                    CameraPreview(session: scanner.session).accessibilityLabel("Camera preview")
                } else {
                    ProgressView()
                }
            }
            .frame(width: 440, height: 300)
            .background(.quaternary)
            .clipShape(RoundedRectangle(cornerRadius: 6))
            if problem == nil {
                Text(note ?? "Hold the invite's QR code up to the camera.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                if denied {
                    Button("Open System Settings") {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera")!)
                    }
                }
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .onAppear(perform: begin)
        .onDisappear(perform: end)
    }

    private func begin() {
        open = true
        guard AVCaptureDevice.default(for: .video) != nil else {
            problem = "This Mac has no camera. Paste the invite instead."
            return
        }
        AVCaptureDevice.requestAccess(for: .video) { granted in
            DispatchQueue.main.async {
                // It may have been closed while macOS was asking.
                guard open else { return }
                if granted {
                    start()
                } else {
                    denied = true
                    problem = "Puddle may not use the camera. Allow it in System Settings, or paste the invite instead."
                }
            }
        }
    }

    private func start() {
        let scanner = CameraScanner()
        scanner.onCode = { code in
            guard open else { return }
            guard let invite = InviteCode.invite(from: code) else {
                note = "That is not a Puddle invite."
                return
            }
            end()
            onScan(invite)
            dismiss()
        }
        scanner.onFailure = {
            guard open else { return }
            end()
            problem = "The camera stopped or could not start. Paste the invite instead."
        }
        self.scanner = scanner
        scanner.start()
    }

    private func end() {
        open = false
        scanner?.stop()
        scanner = nil
    }
}

private struct CameraPreview: NSViewRepresentable {
    let session: AVCaptureSession

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        // Set before wantsLayer, so that the view uses this layer and resizes it.
        view.layer = preview
        view.wantsLayer = true
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {}
}

/// The session is only changed on `queue`, because starting and stopping it blocks.
/// The callbacks are called on the main thread.
private final class CameraScanner: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    let session = AVCaptureSession()
    var onCode: ((String) -> Void)?
    var onFailure: (() -> Void)?
    private let queue = DispatchQueue(label: "io.kmbr.puddle.invite-camera")
    private var stopped = false
    private var observers: [NSObjectProtocol] = []

    func start() {
        for name in [AVCaptureSession.runtimeErrorNotification, AVCaptureDevice.wasDisconnectedNotification] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] event in
                guard let self else { return }
                if let other = event.object as? AVCaptureSession, other !== self.session { return }
                // Another camera may have been unplugged.
                if let device = event.object as? AVCaptureDevice,
                   !self.session.inputs.contains(where: { ($0 as? AVCaptureDeviceInput)?.device == device }) { return }
                self.onFailure?()
            })
        }
        queue.async { [self] in
            guard !stopped else { return }
            let output = AVCaptureVideoDataOutput()
            guard let camera = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: camera),
                  session.canAddInput(input), session.canAddOutput(output) else { return fail() }
            session.beginConfiguration()
            session.addInput(input)
            session.addOutput(output)
            output.setSampleBufferDelegate(self, queue: queue)
            session.commitConfiguration()
            session.startRunning()
            if !session.isRunning { fail() }
        }
    }

    func stop() {
        observers.forEach(NotificationCenter.default.removeObserver)
        observers = []
        queue.async { [self] in
            stopped = true
            session.stopRunning()
        }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard !stopped, let image = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let codes = InviteCode.read(VNImageRequestHandler(cvPixelBuffer: image))
        // With several codes in view, one that is an invite counts.
        guard let code = codes.first(where: { InviteCode.invite(from: $0) != nil }) ?? codes.first else { return }
        DispatchQueue.main.async { self.onCode?(code) }
    }

    private func fail() {
        DispatchQueue.main.async { self.onFailure?() }
    }
}
