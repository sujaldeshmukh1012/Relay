import SwiftUI
import AVFoundation
import Speech

/// Phone-side voice input: records up to 10 seconds, plays it back, and turns it into TEXT on the phone (on-device recognition when the
/// language supports it). Only the words are sent over the mesh; beacons never receive audio.
final class VoiceRecorder: NSObject, ObservableObject, AVAudioPlayerDelegate {
    enum State { case idle, recording, finishing }
    @Published var state: State = .idle
    @Published var transcript = ""
    @Published var seconds = 0
    @Published var level: Float = 0
    @Published var hasAudio = false
    @Published var playing = false
    @Published var error: String?
    @Published var onDevice = false
    let maxSeconds = 10

    private let engine = AVAudioEngine()
    private var request: SFSpeechAudioBufferRecognitionRequest?
    private var task: SFSpeechRecognitionTask?
    private var file: AVAudioFile?
    private var timer: Timer?
    private var player: AVAudioPlayer?
    private let fileURL = FileManager.default.temporaryDirectory.appendingPathComponent("relay-voice.caf")
    private let recognizer = SFSpeechRecognizer(locale: Locale.current) ?? SFSpeechRecognizer(locale: Locale(identifier: "en-US"))

    func start() {
        guard state == .idle else { return }
        stopPlaying(); error = nil; transcript = ""; seconds = 0; hasAudio = false
        SFSpeechRecognizer.requestAuthorization { auth in
            DispatchQueue.main.async {
                guard auth == .authorized else { self.error = "Allow Speech Recognition in Settings to turn your voice into text."; return }
                AVAudioSession.sharedInstance().requestRecordPermission { ok in
                    DispatchQueue.main.async { if ok { self.begin() } else { self.error = "Allow the microphone in Settings to record." } }
                }
            }
        }
    }

    private func begin() {
        do {
            let s = AVAudioSession.sharedInstance()
            try s.setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker]); try s.setActive(true)
            try? FileManager.default.removeItem(at: fileURL)
            let input = engine.inputNode, fmt = input.outputFormat(forBus: 0)
            file = try AVAudioFile(forWriting: fileURL, settings: fmt.settings)
            let req = SFSpeechAudioBufferRecognitionRequest(); req.shouldReportPartialResults = true
            if let r = recognizer, r.supportsOnDeviceRecognition { req.requiresOnDeviceRecognition = true; onDevice = true } else { onDevice = false }
            request = req
            task = recognizer?.recognitionTask(with: req) { [weak self] res, err in
                DispatchQueue.main.async {
                    if let t = res?.bestTranscription.formattedString { self?.transcript = t }
                    if res?.isFinal == true || err != nil { self?.finishRecognition() }
                }
            }
            input.installTap(onBus: 0, bufferSize: 1024, format: fmt) { [weak self] buf, _ in
                self?.request?.append(buf); try? self?.file?.write(from: buf)
                var sum: Float = 0; let n = Int(buf.frameLength)
                if let ch = buf.floatChannelData?[0] { for i in 0..<n { sum += ch[i] * ch[i] } }
                let rms = n > 0 ? sqrt(sum / Float(n)) : 0
                DispatchQueue.main.async { self?.level = min(1, rms * 8) }
            }
            engine.prepare(); try engine.start()
            state = .recording
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                guard let s = self else { return }; s.seconds += 1; if s.seconds >= s.maxSeconds { s.stop() }
            }
        } catch {
            self.error = "Could not start recording: \(error.localizedDescription)"; cleanup()
        }
    }

    func stop() {
        guard state == .recording else { return }
        state = .finishing; timer?.invalidate(); engine.stop(); engine.inputNode.removeTap(onBus: 0); request?.endAudio(); file = nil; hasAudio = true; level = 0
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in if self?.state == .finishing { self?.finishRecognition() } }   // never hang waiting for the recogniser
    }

    private func finishRecognition() {
        task?.cancel(); task = nil; request = nil; state = .idle
        if transcript.isEmpty && error == nil { error = "No words were recognised. Try again closer to the microphone, or type the message." }
    }
    private func cleanup() { engine.stop(); engine.inputNode.removeTap(onBus: 0); task?.cancel(); task = nil; request = nil; file = nil; state = .idle; timer?.invalidate() }

    func play() {
        guard hasAudio, let p = try? AVAudioPlayer(contentsOf: fileURL) else { return }
        player = p; p.delegate = self; p.play(); playing = true
    }
    func stopPlaying() { player?.stop(); playing = false }
    func audioPlayerDidFinishPlaying(_ p: AVAudioPlayer, successfully: Bool) { DispatchQueue.main.async { self.playing = false } }
}

/// Compact recorder row: record (up to 10 s), play back, and the words fill `text`.
struct VoiceBar: View {
    @StateObject private var rec = VoiceRecorder()
    @Binding var text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Button { rec.state == .recording ? rec.stop() : rec.start() } label: {
                    Label(rec.state == .recording ? "Stop" : "Record voice", systemImage: rec.state == .recording ? "stop.circle.fill" : "mic.fill").frame(maxWidth: .infinity)
                }.buttonStyle(SecondaryButtonStyle()).disabled(rec.state == .finishing)
                if rec.hasAudio && rec.state == .idle {
                    Button { rec.playing ? rec.stopPlaying() : rec.play() } label: { Image(systemName: rec.playing ? "pause.fill" : "play.fill").frame(width: 44, height: 44) }.buttonStyle(SecondaryButtonStyle()).frame(width: 56)
                }
            }
            if rec.state == .recording {
                HStack(spacing: 8) {
                    ProgressView(value: Double(rec.seconds), total: Double(rec.maxSeconds)).tint(Theme.danger)
                    Text("\(rec.seconds)/\(rec.maxSeconds) s").font(.system(size: 12, design: .monospaced)).foregroundColor(Theme.textMuted)
                }
                Capsule().fill(Theme.signal).frame(width: max(6, CGFloat(rec.level) * 260), height: 6).animation(.linear(duration: 0.1), value: rec.level)
                if !rec.transcript.isEmpty { Text(rec.transcript).font(.system(size: 13)).foregroundColor(Theme.textSecondary) }
            } else if rec.state == .finishing { HStack(spacing: 6) { ProgressView(); Text("Turning your voice into text…").font(.system(size: 13)).foregroundColor(Theme.textSecondary) } }
            if let e = rec.error { Text(e).font(.system(size: 12)).foregroundColor(Theme.attention) }
            Text(rec.onDevice || rec.state == .idle ? "Up to 10 seconds. Your voice is turned into text on this phone, and only the words are sent. Nobody receives the audio." : "Up to 10 seconds. Only the words are sent.")
                .font(.system(size: 11)).foregroundColor(Theme.textMuted)
        }
        .onChange(of: rec.state) { s in if s == .idle, !rec.transcript.isEmpty { text = text.isEmpty ? rec.transcript : text + " " + rec.transcript } }
    }
}
