import SwiftUI
import UIKit

// RELAY design system (core/design.md s3): midnight ink, warm paper, electric cobalt, plus the SIGNAL teal secondary color.
// Teal means "live radio / link / mesh". It is never a verification verdict; verdict colors stay green/amber/red.

extension UIColor {
    convenience init(hex: UInt32) {
        self.init(red: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255, blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}
extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(UIColor { $0.userInterfaceStyle == .dark ? UIColor(hex: dark) : UIColor(hex: light) })
    }
}

enum Theme {
    static let bg = Color(light: 0xF5F4F0, dark: 0x101725)
    static let surface = Color(light: 0xFFFFFF, dark: 0x182234)
    static let surfaceRaised = Color(light: 0xEBEEF5, dark: 0x243149)
    static let divider = Color(light: 0xDFE2E8, dark: 0x344259)
    static let textPrimary = Color(light: 0x142034, dark: 0xF4F6FA)
    static let textSecondary = Color(light: 0x46536A, dark: 0xB9C5D8)
    static let textMuted = Color(light: 0x58647A, dark: 0xA4B1C5)
    static let accent = Color(light: 0x244EDB, dark: 0xA7BAFF)
    static let onAccent = Color(light: 0xFFFFFF, dark: 0x14234F)
    static let accentSoft = Color(light: 0xE8EEFF, dark: 0x263963)
    /// Secondary color: live link, mesh edges, active transfer.
    static let signal = Color(light: 0x0B8F8A, dark: 0x52D6CC)
    static let signalSoft = Color(light: 0xDDF3F1, dark: 0x143A3C)
    static let hero = Color(light: 0x14223B, dark: 0x1C2D4A)
    static let heroText = Color.white
    static let heroMuted = Color(hex: 0xC0CDE4)
    static let heroSignal = Color(hex: 0x52D6CC)
    static let supported = Color(light: 0x166B48, dark: 0x8BE0B2)
    static let attention = Color(light: 0x865000, dark: 0xFFD28B)
    static let danger = Color(light: 0xB2263A, dark: 0xFF9EAC)
    static let info = Color(light: 0x46536A, dark: 0xB9C5D8)
}
extension Color { init(hex: UInt32) { self.init(UIColor(hex: hex)) } }

// MARK: - components

struct Card<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: Content
    var body: some View {
        content.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface).clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(Theme.divider, lineWidth: 1))
    }
}

struct HeroCard<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content.padding(18).frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.hero).clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(alignment: .topTrailing) { Circle().fill(Theme.heroSignal.opacity(0.10)).frame(width: 140, height: 140).offset(x: 40, y: -50).clipped() }
            .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct Pill: View {
    let text: String; var icon: String? = nil; var tint: Color = Theme.info
    var body: some View {
        HStack(spacing: 5) {
            if let icon { Image(systemName: icon).font(.system(size: 11, weight: .bold)) }
            Text(text).font(.system(size: 12, weight: .semibold)).lineLimit(1).fixedSize(horizontal: true, vertical: false)
        }
        .foregroundColor(tint).padding(.horizontal, 9).padding(.vertical, 4)
        .background(tint.opacity(0.14)).clipShape(Capsule())
    }
}

struct SectionTitle: View {
    let text: String; var trailing: String? = nil
    var body: some View {
        HStack { Text(text).font(.system(size: 17, weight: .semibold)).foregroundColor(Theme.textPrimary); Spacer()
            if let trailing { Text(trailing).font(.footnote).foregroundColor(Theme.textMuted) } }.padding(.horizontal, 4)
    }
}

struct MetricTile: View {
    let value: String; let label: String; let icon: String; var tint: Color = Theme.accent
    var body: some View {
        Card(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                Image(systemName: icon).font(.system(size: 15, weight: .semibold)).foregroundColor(tint)
                    .frame(width: 30, height: 30).background(tint.opacity(0.13)).clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                Text(value).font(.system(size: 26, weight: .bold, design: .rounded)).foregroundColor(Theme.textPrimary).monospacedDigit()
                Text(label).font(.system(size: 13)).foregroundColor(Theme.textSecondary).lineLimit(2)
            }
        }
    }
}

/// Key / value row used in detail cards. `mono` for identifiers.
struct KV: View {
    let key: String; let value: String; var mono = false; var tint: Color? = nil; var note: String? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline) {
                Text(key).font(.system(size: 14)).foregroundColor(Theme.textMuted)
                Spacer(minLength: 12)
                Text(value).font(mono ? .system(size: 12, design: .monospaced) : .system(size: 15, weight: .medium))
                    .foregroundColor(tint ?? Theme.textPrimary).multilineTextAlignment(.trailing).textSelection(.enabled)
            }
            if let note { Text(note).font(.system(size: 12)).foregroundColor(Theme.textMuted) }
        }.padding(.vertical, 7)
    }
}
struct Hairline: View { var body: some View { Rectangle().fill(Theme.divider).frame(height: 1) } }

struct PrimaryButtonStyle: ButtonStyle {
    var tint: Color = Theme.accent; var fg: Color = Theme.onAccent
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 16, weight: .semibold)).foregroundColor(fg)
            .frame(maxWidth: .infinity, minHeight: 48).background(tint.opacity(configuration.isPressed ? 0.85 : 1))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}
struct SecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 15, weight: .semibold)).foregroundColor(Theme.accent)
            .frame(maxWidth: .infinity, minHeight: 44).background(Theme.accentSoft.opacity(configuration.isPressed ? 0.7 : 1))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

struct Screen<Content: View>: View {
    let title: String; var subtitle: String? = nil
    @ViewBuilder var content: Content
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    BannerView()
                    content
                }.padding(.horizontal, 16).padding(.top, 6).padding(.bottom, 30)
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle(title).navigationBarTitleDisplayMode(.large)
            .keyboardDismissable()
        }
    }
}

/// Lets people close the keyboard: drag the page, or tap Done above the keyboard (multi-line fields use Return for a new line).
extension View {
    func keyboardDismissable() -> some View {
        self.scrollDismissesKeyboard(.interactively)
            .toolbar { ToolbarItemGroup(placement: .keyboard) { Spacer(); Button("Done") { hideKeyboard() }.fontWeight(.semibold) } }
    }
}
func hideKeyboard() { UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil) }

/// Pushed page inside an existing NavigationStack (no stack of its own).
struct Page<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) { BannerView(); content }.padding(.horizontal, 16).padding(.top, 6).padding(.bottom, 30)
        }
        .background(Theme.bg.ignoresSafeArea()).navigationTitle(title).navigationBarTitleDisplayMode(.large)
        .keyboardDismissable()
    }
}

struct BannerView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if let b = model.banner {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundColor(Theme.attention)
                Text(b).font(.footnote).foregroundColor(Theme.textPrimary)
                Spacer()
                Button("Dismiss") { model.banner = nil }.font(.footnote.weight(.semibold))
            }.padding(12).background(Theme.attention.opacity(0.14)).clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
    }
}

// MARK: - plain-language helpers

enum Friendly {
    static func ago(_ d: Date?, now: Date = Date()) -> String {
        guard let d else { return "never" }
        let s = Int(now.timeIntervalSince(d))
        if s < 5 { return "just now" }
        if s < 60 { return "\(s) s ago" }
        if s < 3600 { return "\(s / 60) min ago" }
        if s < 86400 { return "\(s / 3600) h ago" }
        return "\(s / 86400) d ago"
    }
    static func bytes(_ n: Int) -> String {
        if n < 1024 { return "\(n) B" }
        if n < 1024 * 1024 { return String(format: "%.1f KB", Double(n) / 1024) }
        return String(format: "%.1f MB", Double(n) / 1048576)
    }
    static func signal(_ rssi: Int?) -> (label: String, bars: Int) {
        guard let r = rssi else { return ("unknown", 0) }
        if r >= -55 { return ("Excellent", 4) }
        if r >= -67 { return ("Good", 3) }
        if r >= -80 { return ("Fair", 2) }
        return ("Weak", 1)
    }
}
