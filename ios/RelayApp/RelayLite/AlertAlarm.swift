import SwiftUI
import AVFoundation
import AudioToolbox
import RelayProtocol
import RelayKit

/// An emergency alert that just arrived and is being shown full screen with a siren.
struct ActiveAlert: Identifiable, Equatable {
    let id: Data
    let text: String
    let from: String
    let official: Bool
    let arrived: Date
}

/// Watches the signed message store for NEW alerts from an admin or the station and raises a full-screen popup with a loud siren.
/// - Only alerts that arrive while the app is running ring; alerts already stored at launch never do.
/// - Alerts you sent yourself never ring.
/// - The siren stops on "Stop alarm" and always after 60 s. It cannot override the phone's volume setting or ring while the app is closed.
final class AlertMonitor: ObservableObject {
    @Published var active: ActiveAlert?
    private weak var model: AppModel?
    private var timer: Timer?
    private var seen: Set<Data>?
    private let siren = Siren()

    func start(_ m: AppModel) {
        model = m
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in self?.scan() }
    }

    func stopAlarm() { siren.stop() }
    func dismiss() { siren.stop(); active = nil }

    private func scan() {
        guard let node = model?.node, let trust = node.trust else { return }
        let me = node.deviceID
        var fresh: [(SignedObject, LiteMessage)] = []
        var all = Set<Data>()
        for o in node.objects(ofType: .message) {
            guard let p = try? MessagePayload(payload: o.payload), let m = LiteMessage.parse(p.body), m.kind == .alert else { continue }
            let admin = trust.isAuthority(o.origin) || (trust.roles(of: o.origin) & 0x08) != 0
            guard o.origin != me, admin else { continue }          // same rule as the message list: alerts count only from admins
            all.insert(o.objectID)
            if seen?.contains(o.objectID) == false { fresh.append((o, m)) }
        }
        if seen == nil { seen = all; return }                       // first pass: whatever is already here does not ring
        seen = (seen ?? []).union(all)
        guard let (o, m) = fresh.max(by: { $0.1.ts < $1.1.ts }) else { return }
        let who = trust.isAuthority(o.origin) ? "Station" : "Admin \(o.origin.hex.prefix(6).uppercased())"
        DispatchQueue.main.async {
            self.active = ActiveAlert(id: o.objectID, text: m.text, from: who, official: true, arrived: Date())
            self.siren.start()
        }
    }
}

/// Loud two-tone siren generated in code (full-scale square waves, 1 kHz / 1.4 kHz alternating), looped, with vibration.
final class Siren {
    private var player: AVAudioPlayer?
    private var vibrate: Timer?
    private var autoStop: Timer?

    private static let wav: Data = {
        let rate = 44_100, seconds = 1.6
        var pcm = [Int16](); pcm.reserveCapacity(Int(Double(rate) * seconds))
        for i in 0..<Int(Double(rate) * seconds) {
            let t = Double(i) / Double(rate)
            let f = (Int(t / 0.4) % 2 == 0) ? 1000.0 : 1400.0
            let phase = (t * f).truncatingRemainder(dividingBy: 1)
            pcm.append(phase < 0.5 ? 30_000 : -30_000)
        }
        func le32(_ v: Int) -> [UInt8] { [UInt8(v & 255), UInt8((v >> 8) & 255), UInt8((v >> 16) & 255), UInt8((v >> 24) & 255)] }
        func le16(_ v: Int) -> [UInt8] { [UInt8(v & 255), UInt8((v >> 8) & 255)] }
        var d = Data("RIFF".utf8); d.append(contentsOf: le32(36 + pcm.count * 2)); d.append(Data("WAVEfmt ".utf8))
        d.append(contentsOf: le32(16) + le16(1) + le16(1) + le32(rate) + le32(rate * 2) + le16(2) + le16(16))
        d.append(Data("data".utf8)); d.append(contentsOf: le32(pcm.count * 2))
        pcm.withUnsafeBytes { d.append(contentsOf: $0) }
        return d
    }()

    func start() {
        stop()
        // .playback ignores the silent switch; the phone's volume buttons still apply.
        try? AVAudioSession.sharedInstance().setCategory(.playback, mode: .default, options: [])
        try? AVAudioSession.sharedInstance().setActive(true)
        player = try? AVAudioPlayer(data: Self.wav)
        player?.numberOfLoops = -1; player?.volume = 1.0; player?.prepareToPlay(); player?.play()
        AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)
        vibrate = Timer.scheduledTimer(withTimeInterval: 1.2, repeats: true) { _ in AudioServicesPlaySystemSound(kSystemSoundID_Vibrate) }
        autoStop = Timer.scheduledTimer(withTimeInterval: 60, repeats: false) { [weak self] _ in self?.stop() }
    }

    func stop() {
        player?.stop(); player = nil
        vibrate?.invalidate(); vibrate = nil; autoStop?.invalidate(); autoStop = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }
}

struct AlertPopup: View {
    @EnvironmentObject var alerts: AlertMonitor
    let alert: ActiveAlert
    @State private var silenced = false
    var body: some View {
        ZStack {
            Color(red: 0.70, green: 0.07, blue: 0.11).ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 64)).foregroundColor(.white)
                Text("EMERGENCY ALERT").font(.system(size: 28, weight: .heavy)).tracking(1.5).foregroundColor(.white)
                Text("From \(alert.from) · verified signature").font(.system(size: 15, weight: .semibold)).foregroundColor(.white.opacity(0.85))
                ScrollView { Text(alert.text).font(.system(size: 24, weight: .bold)).foregroundColor(.white).multilineTextAlignment(.center).frame(maxWidth: .infinity).padding() }
                Spacer(minLength: 0)
                Button { alerts.stopAlarm(); silenced = true } label: {
                    Text(silenced ? "Alarm stopped" : "STOP ALARM").font(.system(size: 22, weight: .heavy)).frame(maxWidth: .infinity).padding(.vertical, 18)
                        .background(Color.white.opacity(silenced ? 0.4 : 1)).foregroundColor(Color(red: 0.70, green: 0.07, blue: 0.11)).clipShape(RoundedRectangle(cornerRadius: 14))
                }.disabled(silenced)
                Button { alerts.dismiss() } label: {
                    Text("Close").font(.system(size: 18, weight: .semibold)).frame(maxWidth: .infinity).padding(.vertical, 14)
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.white, lineWidth: 2)).foregroundColor(.white)
                }
            }.padding(24)
        }
    }
}
