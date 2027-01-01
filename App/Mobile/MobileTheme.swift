import SwiftUI
import UIKit

/// RawlineMobile's look (MobileStyle, MobilePalette, MobileGlass): the neutral style (true black at night, white by day),
/// grey, pastel and winter, the Geologica font and the glass rows and cards every screen is built from.
enum MobileStyle: String, CaseIterable, Identifiable {
    case neutral, grey, pastel, winter
    var id: String { rawValue }
    var title: LocalizedStringKey {
        switch self {
        case .neutral: return "Классический"
        case .grey: return "Серый"
        case .pastel: return "Пастельный"
        case .winter: return "Зимний"
        }
    }
}

/// The app's night mode, as Android's Theme setting: follow the system, always light or always dark.
enum MobileNight: String, CaseIterable, Identifiable {
    case system, light, dark
    var id: String { rawValue }
    var title: LocalizedStringKey {
        switch self {
        case .system: return "Как в системе"
        case .light: return "Светлая"
        case .dark: return "Тёмная"
        }
    }
    var scheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

private func rgb(_ r: Double, _ g: Double, _ b: Double, _ a: Double = 255) -> Color {
    Color(.sRGB, red: r / 255, green: g / 255, blue: b / 255, opacity: a / 255)
}

/// MobilePalette for one style and scheme.
struct MobilePalette {
    let style: MobileStyle
    let dark: Bool

    var pastel: Bool { style == .pastel }
    var grey: Bool { style == .grey }
    /// Rawline Winter: a night sky with snow falling over the app (SnowView).
    var winter: Bool { style == .winter }
    /// Styles that have no day of their own.
    var alwaysDark: Bool { grey || winter }
    /// Android's "light": neither OLED nor night.
    var light: Bool { !dark && !alwaysDark }
    var oled: Bool { dark && !pastel && !alwaysDark }

    static let lilac = rgb(0x7C, 0x6B, 0xF2)

    var background: Color {
        if pastel && light { return rgb(255, 228, 214) }
        if pastel { return rgb(22, 20, 31) }
        if grey { return rgb(35, 37, 41) }
        if winter { return rgb(0x0D, 0x11, 0x2E) }
        return light ? .white : .black
    }
    var surface: Color {
        if pastel && light { return .white }
        if pastel { return rgb(42, 36, 62) }
        return light ? rgb(255, 255, 255, 190) : rgb(255, 255, 255, 18)
    }
    var solid: Color {
        if pastel && light { return rgb(255, 247, 252) }
        if pastel { return rgb(36, 31, 51) }
        if grey { return rgb(45, 48, 53) }
        if winter { return rgb(0x1D, 0x20, 0x40) }
        return light ? rgb(243, 243, 246) : rgb(21, 21, 24)
    }
    var text: Color {
        if pastel && light { return rgb(0x1B, 0x1C, 0x2A) }
        if pastel { return rgb(0xF4, 0xF2, 0xFA) }
        if grey { return rgb(241, 242, 244) }
        if winter { return rgb(0xF4, 0xF6, 0xFF) }
        return light ? rgb(10, 10, 11) : rgb(245, 245, 247)
    }
    var muted: Color {
        if pastel && light { return rgb(110, 108, 136) }
        if pastel { return rgb(176, 170, 198) }
        if grey { return rgb(173, 177, 184) }
        if winter { return rgb(0xA0, 0xA6, 0xC8) }
        return light ? rgb(105, 105, 112) : rgb(142, 142, 150)
    }
    /// The darker field inside a card.
    var well: Color {
        if pastel && light { return rgb(124, 107, 242, 18) }
        if pastel { return rgb(255, 255, 255, 28) }
        return light ? rgb(0, 0, 0, 16) : rgb(255, 255, 255, 20)
    }
    var frosted: Color {
        if pastel && light { return rgb(255, 250, 252, 248) }
        if pastel { return rgb(24, 20, 36, 248) }
        if grey { return rgb(35, 37, 41, 248) }
        if winter { return rgb(0x14, 0x17, 0x34, 248) }
        return light ? rgb(250, 250, 252, 248) : rgb(0, 0, 0, 248)
    }
    var outline: Color { muted.opacity(55 / 255) }
    var accent: Color { pastel ? Self.lilac : text }
    /// Ping colours of the rows (RawlineMobile's latency text).
    var good: Color { rgb(76, 175, 80) }
    var fair: Color { rgb(255, 160, 0) }
    var bad: Color { rgb(229, 57, 53) }

    // Corner radii (dp = pt).
    static let row: CGFloat = 20
    static let card: CGFloat = 28
    static let wellRadius: CGFloat = 18

    /// The glass body of a row or card: lighter at the top, one thin rim (MobileGlass).
    func glassBody(tint: Color? = nil) -> LinearGradient {
        let high: Color, low: Color
        if winter, let tint, tint == accent {
            // What is chosen: a plate of its own colour, not a lit glass.
            high = rgb(0x37, 0x3B, 0x62); low = high
        } else if let tint {
            high = tint.opacity((pastel && light ? 88 : pastel ? 96 : light ? 36 : 44) / 255)
            low = tint.opacity((pastel && light ? 48 : pastel ? 64 : light ? 20 : 26) / 255)
        } else if pastel && light {
            high = rgb(255, 255, 255, 248); low = rgb(255, 250, 252, 242)
        } else if pastel {
            high = rgb(54, 46, 82, 236); low = rgb(36, 40, 70, 230)
        } else if light {
            high = rgb(255, 255, 255, 205); low = rgb(248, 248, 250, 160)
        } else {
            high = rgb(255, 255, 255, 15); low = rgb(255, 255, 255, 9)
        }
        return LinearGradient(colors: [high, low], startPoint: .top, endPoint: .bottom)
    }

    func glassRim(tint: Color? = nil) -> LinearGradient {
        let line = tint ?? (pastel ? .white : light ? .black : .white)
        let top: Double = tint != nil ? 90 : pastel && light ? 200 : pastel ? 56 : light ? 20 : 30
        let bottom: Double = tint != nil ? 50 : pastel && light ? 70 : pastel ? 24 : light ? 12 : 14
        return LinearGradient(colors: [line.opacity(top / 255), line.opacity(bottom / 255)], startPoint: .top, endPoint: .bottom)
    }
}

private struct PaletteKey: EnvironmentKey {
    static let defaultValue = MobilePalette(style: .neutral, dark: true)
}

extension EnvironmentValues {
    var palette: MobilePalette {
        get { self[PaletteKey.self] }
        set { self[PaletteKey.self] = newValue }
    }
}

/// Puts the palette of the chosen style and the current scheme into the environment, with the matching background.
struct MobileThemed: ViewModifier {
    @AppStorage("uiStyle") private var style = MobileStyle.neutral.rawValue
    @AppStorage("nightMode") private var night = MobileNight.system.rawValue
    @Environment(\.colorScheme) private var system

    func body(content: Content) -> some View {
        let night = MobileNight(rawValue: night) ?? .system
        let dark = night.scheme.map { $0 == .dark } ?? (system == .dark)
        let palette = MobilePalette(style: MobileStyle(rawValue: style) ?? .neutral, dark: dark)
        // Grey and Winter are always dark; otherwise the chosen theme, or the system's when it follows the system.
        let scheme: ColorScheme? = palette.alwaysDark ? .dark : night.scheme
        content
            .environment(\.palette, palette)
            // The scheme goes on the window, not on each presentation: every sheet used to set its own
            // preferredColorScheme, and those fought over the window when one opened or closed, so system
            // text blinked and for a moment took the other scheme's colour on the palette's background.
            .background(WindowScheme(scheme: scheme, snow: palette.winter).frame(width: 0, height: 0).accessibilityHidden(true))
            .environment(\.colorScheme, scheme ?? system)
            .tint(palette.accent)
            .toggleStyle(MobileToggleStyle())
            .font(.geologica(16))
    }
}

extension View {
    func mobileThemed() -> some View { modifier(MobileThemed()) }
}

/// Sets the window's interface style, which every sheet, alert, menu and the keyboard follow, and the snow over them.
private struct WindowScheme: UIViewRepresentable {
    let scheme: ColorScheme?
    let snow: Bool

    func makeUIView(context: Context) -> Probe { Probe() }
    func updateUIView(_ view: Probe, context: Context) {
        view.snow = snow
        view.style = scheme.map { $0 == .dark ? .dark : .light } ?? .unspecified
    }

    final class Probe: UIView {
        var snow = false
        var style: UIUserInterfaceStyle = .unspecified { didSet { apply() } }
        override func didMoveToWindow() { super.didMoveToWindow(); apply() }
        private func apply() {
            guard let window else { return }
            SnowView.show(snow, in: window)
            if window.overrideUserInterfaceStyle != style { window.overrideUserInterfaceStyle = style }
        }
    }
}

extension Font {
    /// Geologica, the font every RawlineMobile screen uses (res/font/geologica.xml).
    static func geologica(_ size: CGFloat, _ weight: Font.Weight = .regular) -> Font {
        let name: String
        switch weight {
        case .bold, .heavy, .black, .semibold: name = "Geologica-Bold"
        case .medium: name = "Geologica-Medium"
        default: name = "Geologica-Regular"
        }
        return .custom(name, size: size, relativeTo: .body)
    }
}

/// A row or card in glass (MobilePalette.rowShape / cardShape); pastel draws a solid plate with a soft shadow.
struct GlassShape: ViewModifier {
    @Environment(\.palette) private var palette
    var radius: CGFloat = MobilePalette.row
    var tint: Color?

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content.background {
            ZStack {
                if palette.pastel && tint == nil {
                    shape.fill(Color(.sRGB, red: 60 / 255, green: 36 / 255, blue: 100 / 255, opacity: palette.light ? 28 / 255 : 64 / 255))
                        .offset(y: 5)
                }
                shape.fill(palette.glassBody(tint: tint))
                shape.strokeBorder(palette.glassRim(tint: tint), lineWidth: 0.75)
            }
        }
    }
}

extension View {
    func glass(_ radius: CGFloat = MobilePalette.row, tint: Color? = nil) -> some View {
        modifier(GlassShape(radius: radius, tint: tint))
    }
}

/// The round glass buttons of the home screen's top bar and the plus beside the group picker.
struct GlassIconButton: View {
    @Environment(\.palette) private var palette
    let symbol: String
    var size: CGFloat = 62
    var symbolSize: CGFloat = 22
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: symbolSize, weight: .regular))
                .foregroundStyle(palette.text)
                .frame(width: size, height: size)
                .glass(size / 2)
        }
        .buttonStyle(PressScale())
    }
}

/// The small square buttons beside a list's title (ping, refresh, more): an outline, no fill (subscriptionActionShape).
struct OutlineIconButton: View {
    @Environment(\.palette) private var palette
    let symbol: String
    var spinning = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            MobileIcon(symbol, size: 20, spinning: spinning)
                .foregroundStyle(palette.text)
                .frame(width: 46, height: 46)
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.outline, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(PressScale())
    }
}

/// Android's pressed state: a slight shrink instead of a highlight.
struct PressScale: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .opacity(configuration.isPressed ? 0.85 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// What lies behind every screen, edge to edge: the palette's colour, or Winter's night sky.
struct MobileBackdrop: View {
    @Environment(\.palette) private var palette

    var body: some View {
        if palette.winter {
            LinearGradient(stops: [.init(color: rgb(0x07, 0x0C, 0x20), location: 0), .init(color: rgb(0x0B, 0x0F, 0x2A), location: 0.25),
                                   .init(color: rgb(0x0E, 0x13, 0x31), location: 0.55), .init(color: rgb(0x18, 0x15, 0x34), location: 1)],
                           startPoint: .top, endPoint: .bottom)
                .ignoresSafeArea()
        } else {
            palette.background.ignoresSafeArea()
        }
    }
}

/// A screen on that background.
struct MobileScreen<Content: View>: View {
    @Environment(\.palette) private var palette
    @ViewBuilder let content: () -> Content

    var body: some View {
        ZStack {
            MobileBackdrop()
            content()
        }
        .foregroundStyle(palette.text)
    }
}

/// One settings-style row: an icon in a rounded well, a bold title, a chevron (MobileSettingsStyle).
struct MobileMenuRow: View {
    @Environment(\.palette) private var palette
    let symbol: String
    let title: LocalizedStringKey
    var subtitle: String?
    var chevron = true

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: symbol)
                .font(.system(size: 20))
                .foregroundStyle(palette.text)
                .frame(width: 40, height: 40)
                .background(palette.well, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.geologica(17, .bold)).foregroundStyle(palette.text)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle).font(.geologica(13)).foregroundStyle(palette.muted).lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            if chevron {
                Image(systemName: "chevron.right").font(.system(size: 17, weight: .regular)).foregroundStyle(palette.muted)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(minHeight: 66)
        .glass(MobilePalette.card)
        .contentShape(Rectangle())
    }
}

/// A sheet of actions as RawlineMobile's MobileSheetDialog: a title and glass rows, each with an icon.
struct MobileActionSheet: View {
    struct Action: Identifiable {
        let id = UUID()
        let symbol: String
        let title: LocalizedStringKey
        var destructive = false
        let run: () -> Void
    }

    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    let title: String
    let actions: [Action]

    var body: some View {
        FittedSheet {
                VStack(alignment: .leading, spacing: 12) {
                    Text(title).font(.geologica(22, .bold)).padding(.horizontal, 20).padding(.top, 28).padding(.bottom, 8)
                    ForEach(actions) { action in
                        Button {
                            dismiss()
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { action.run() }
                        } label: {
                            HStack(spacing: 18) {
                                Image(systemName: action.symbol).font(.system(size: 22)).frame(width: 32)
                                Text(action.title).font(.geologica(19, .bold))
                                Spacer()
                            }
                            .foregroundStyle(action.destructive ? palette.bad : palette.text)
                            .padding(.horizontal, 20)
                            .frame(height: 68)
                            .glass(MobilePalette.card)
                        }
                        .buttonStyle(PressScale())
                    }
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 24)
        }
    }
}

/// Country flags as RawlineMobile draws them (MobileCountryFlags): the first flag emoji in a name, a picture from
/// flag-icons when there is one, else the emoji itself.
enum CountryFlags {
    private static let cache = NSCache<NSString, UIImage>()

    /// The first flag in a name and the name without it.
    static func split(_ name: String) -> (flag: String?, rest: String) {
        var scalars = Array(name.unicodeScalars)
        for i in 0..<max(0, scalars.count - 1) {
            let a = scalars[i].value, b = scalars[i + 1].value
            if (0x1F1E6...0x1F1FF).contains(a), (0x1F1E6...0x1F1FF).contains(b) {
                let flag = String(String.UnicodeScalarView(scalars[i...i + 1]))
                scalars.removeSubrange(i...i + 1)
                let rest = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespaces)
                return (flag, rest.isEmpty ? name : rest)
            }
        }
        return (nil, name)
    }

    /// The ISO code of a regional-indicator flag ("🇫🇮" → "fi").
    static func code(_ flag: String) -> String? {
        let letters = flag.unicodeScalars.compactMap { s -> Character? in
            guard (0x1F1E6...0x1F1FF).contains(s.value) else { return nil }
            return Character(UnicodeScalar(s.value - 0x1F1E6 + 97)!)
        }
        return letters.count == 2 ? String(letters) : nil
    }

    static func image(_ code: String) -> UIImage? {
        if let hit = cache.object(forKey: code as NSString) { return hit }
        guard let url = Bundle.main.url(forResource: code, withExtension: "png", subdirectory: "Flags"),
              let image = UIImage(contentsOfFile: url.path) else { return nil }
        cache.setObject(image, forKey: code as NSString)
        return image
    }
}

/// RawlineMobile's new-style switch (mobile_switch_track_new, mobile_switch_thumb_drop): a glass track in a thin
/// rim that fills and lights with the accent when on, and a raised drop for a knob, lit from the top left.
/// The system switch took the accent, which in the neutral palettes is the text colour: a white knob on a white
/// track, on and off hard to tell apart.
struct MobileToggleStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration)
    }

    private struct Row: View {
        let configuration: Configuration
        @Environment(\.palette) private var palette
        @Environment(\.isEnabled) private var enabled

        var body: some View {
            let on = configuration.isOn
            HStack {
                configuration.label
                Spacer(minLength: 12)
                ZStack(alignment: on ? .trailing : .leading) {
                    Capsule()
                        .fill(on ? palette.accent.opacity(0.22) : palette.muted.opacity(0.08))
                        .overlay(Capsule().fill(LinearGradient(colors: [.white.opacity(0.18), .clear, .black.opacity(0.12)],
                                                               startPoint: .top, endPoint: .bottom)))
                        .overlay(Capsule().strokeBorder(on ? palette.accent.opacity(0.75) : palette.muted.opacity(0.45), lineWidth: 1))
                        .frame(width: 50, height: 30)
                    Circle()
                        .fill(palette.text.opacity(on ? 1 : 0.7))
                        .overlay(Circle().fill(LinearGradient(colors: [.clear, .black.opacity(0.28)], startPoint: .center, endPoint: .bottom)))
                        .overlay(Circle().fill(RadialGradient(colors: [.white.opacity(0.45), .clear], center: UnitPoint(x: 0.3, y: 0.25),
                                                              startRadius: 0, endRadius: 10)))
                        .frame(width: 22, height: 22)
                        .shadow(color: .black.opacity(0.3), radius: 2, y: 1)
                        .padding(.horizontal, 4)
                }
                .opacity(enabled ? 1 : 0.4)
                .animation(.spring(response: 0.28, dampingFraction: 0.72), value: on)
            }
            .contentShape(Rectangle())
            .onTapGesture { if enabled { configuration.isOn.toggle() } }
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isButton)
            .accessibilityValue(on ? Text("включено") : Text("выключено"))
        }
    }
}

/// RawlineMobile's own drawn icons (res/drawable/ic_mobile_*.xml, 24×24, 1.7 stroke) where SF Symbols differ:
/// "rl.test" is the speedometer of the ping test, "rl.refresh" the subscription's two arrows. Any other name is
/// an SF Symbol.
struct MobileIcon: View {
    let name: String
    let size: CGFloat
    var spinning = false
    @State private var turn = false

    init(_ name: String, size: CGFloat, spinning: Bool = false) {
        self.name = name
        self.size = size
        self.spinning = spinning
    }

    var body: some View {
        switch name {
        case "rl.test":
            MobileGlyph(kind: .test).stroke(style: StrokeStyle(lineWidth: size * 1.7 / 24, lineCap: .round, lineJoin: .round))
                .frame(width: size * 1.15, height: size * 1.15)
        case "rl.refresh":
            // Turns once every 900 ms while the subscription updates (RawlineMobile's RotateDrawable).
            MobileGlyph(kind: .refresh).stroke(style: StrokeStyle(lineWidth: size * 1.7 / 24, lineCap: .round, lineJoin: .round))
                .frame(width: size * 1.15, height: size * 1.15)
                .rotationEffect(.degrees(turn ? 360 : 0))
                .animation(spinning ? .linear(duration: 0.9).repeatForever(autoreverses: false) : .easeOut(duration: 0.2), value: turn)
                .onAppear { turn = spinning }
                .onChange(of: spinning) { turn = $0 }
        default:
            Image(systemName: name).font(.system(size: size))
        }
    }
}

struct MobileGlyph: Shape {
    enum Kind { case test, refresh }
    let kind: Kind

    func path(in rect: CGRect) -> Path {
        let k = min(rect.width, rect.height) / 24
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: rect.minX + x * k, y: rect.minY + y * k) }
        var path = Path()
        switch kind {
        case .test:
            // M4,19 C1.3,15.8 1.4,10.9 4.3,7.7 C8.6,3 15.4,3 19.7,7.7 C22.6,10.9 22.7,15.8 20,19 M12,15 L17,9
            path.move(to: p(4, 19))
            path.addCurve(to: p(4.3, 7.7), control1: p(1.3, 15.8), control2: p(1.4, 10.9))
            path.addCurve(to: p(19.7, 7.7), control1: p(8.6, 3), control2: p(15.4, 3))
            path.addCurve(to: p(20, 19), control1: p(22.6, 10.9), control2: p(22.7, 15.8))
            path.move(to: p(12, 15)); path.addLine(to: p(17, 9))
        case .refresh:
            // M20,7 L20,2 M20,7 L15,7 M4,17 L4,22 M4,17 L9,17 M20,7 C18.5,4 15.5,3 12,3 C7,3 3,7 3,12
            // M4,17 C5.5,20 8.5,21 12,21 C17,21 21,17 21,12
            path.move(to: p(20, 7)); path.addLine(to: p(20, 2))
            path.move(to: p(20, 7)); path.addLine(to: p(15, 7))
            path.move(to: p(4, 17)); path.addLine(to: p(4, 22))
            path.move(to: p(4, 17)); path.addLine(to: p(9, 17))
            path.move(to: p(20, 7))
            path.addCurve(to: p(12, 3), control1: p(18.5, 4), control2: p(15.5, 3))
            path.addCurve(to: p(3, 12), control1: p(7, 3), control2: p(3, 7))
            path.move(to: p(4, 17))
            path.addCurve(to: p(12, 21), control1: p(5.5, 20), control2: p(8.5, 21))
            path.addCurve(to: p(21, 12), control1: p(17, 21), control2: p(21, 17))
        }
        return path
    }
}

/// The desktop's speed test mark (NewHome.cpp): a gauge whose needle sweeps while the server is measured.
struct SpeedGauge: View {
    @Environment(\.palette) private var palette

    var body: some View {
        // From the clock, so a row drawn anew goes on from the same place.
        TimelineView(.animation) { context in
            let turn = (context.date.timeIntervalSinceReferenceDate * 270).truncatingRemainder(dividingBy: 360)
            let swing = sin(turn * .pi / 180)
            Canvas { canvas, box in
                let centre = CGPoint(x: box.width / 2, y: box.height / 2 + 3), r: CGFloat = 10
                let style = StrokeStyle(lineWidth: 2, lineCap: .round)
                func arc(_ degrees: Double) -> Path {
                    var path = Path()
                    path.addArc(center: centre, radius: r, startAngle: .degrees(160), endAngle: .degrees(160 + degrees), clockwise: false)
                    return path
                }
                canvas.stroke(arc(220), with: .color(palette.text.opacity(90 / 255)), style: style)
                canvas.stroke(arc(110 + 95 * swing), with: .color(palette.text), style: style)
                let angle = (90 - 95 * swing) * .pi / 180
                var needle = Path()
                needle.move(to: centre)
                needle.addLine(to: CGPoint(x: centre.x + cos(angle) * r * 0.72, y: centre.y - sin(angle) * r * 0.72))
                canvas.stroke(needle, with: .color(palette.text), style: style)
                canvas.fill(Path(ellipseIn: CGRect(x: centre.x - 2, y: centre.y - 2, width: 4, height: 4)), with: .color(palette.text))
            }
        }
        .frame(width: 28, height: 32)
        .accessibilityLabel("Тест скорости")
    }
}

/// Android's indeterminate ring (the ProgressBar beside a server while it is pinged): an arc that grows and
/// shrinks as it turns, in the accent.
struct MobileSpinner: View {
    @Environment(\.palette) private var palette
    var size: CGFloat = 20
    /// When this spinner started: a new one (a new test) begins from the start of the turn.
    @State private var start = Date()

    var body: some View {
        // Drawn every screen frame from the clock (Material's indeterminate ring: the arc grows and shrinks
        // while the whole turns), so list updates around it cannot stall or jump it.
        TimelineView(.animation) { context in
            let t = context.date.timeIntervalSince(start)
            let cycle = 1.333
            let phase = t.truncatingRemainder(dividingBy: cycle) / cycle
            let eased = 0.5 - 0.5 * cos(phase * 2 * .pi)
            let sweep = 0.08 + 0.64 * eased
            Canvas { canvas, box in
                let w = size * 0.1
                let rect = CGRect(origin: .zero, size: box).insetBy(dx: w / 2, dy: w / 2)
                var arc = Path()
                let from = Angle.degrees((t * 300).truncatingRemainder(dividingBy: 360))
                arc.addArc(center: CGPoint(x: rect.midX, y: rect.midY), radius: rect.width / 2,
                           startAngle: from, endAngle: from + .degrees(360 * sweep), clockwise: false)
                canvas.stroke(arc, with: .color(palette.accent), style: StrokeStyle(lineWidth: w, lineCap: .round))
            }
        }
        .frame(width: size, height: size)
    }
}
