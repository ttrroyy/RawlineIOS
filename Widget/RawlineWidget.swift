import AppIntents
import SwiftUI
import WidgetKit

/// The Home Screen widget (status and a switch, iOS 17) and the Control Center switch (iOS 18), as
/// RawlineMobile's app widget and Quick Settings tile.
@main
struct RawlineWidgets: WidgetBundle {
    var body: some Widget {
        StatusWidget()
        if #available(iOSApplicationExtension 18.0, *) {
            TunnelControl()
        }
    }
}

struct TunnelToggleIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Rawline VPN"

    @Parameter(title: "Включён")
    var value: Bool

    func perform() async throws -> some IntentResult {
        try await TunnelSwitch.set(value)
        return .result()
    }
}

struct StatusEntry: TimelineEntry {
    let date: Date
    let on: Bool
    let server: String
}

struct StatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> StatusEntry { StatusEntry(date: Date(), on: false, server: "Rawline") }

    func getSnapshot(in context: Context, completion: @escaping (StatusEntry) -> Void) {
        Task { completion(await entry()) }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        Task { completion(Timeline(entries: [await entry()], policy: .after(Date().addingTimeInterval(900)))) }
    }

    private func entry() async -> StatusEntry {
        let db = ProfileDatabase.load()
        let name = db.profiles.first { $0.id == db.selected }?.name ?? "Rawline"
        return StatusEntry(date: Date(), on: await TunnelSwitch.isOn(), server: name)
    }
}

struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "RawlineStatus", provider: StatusProvider()) { entry in
            StatusView(entry: entry)
        }
        .configurationDisplayName("Rawline")
        .description("Состояние VPN и быстрый переключатель.")
        .supportedFamilies([.systemSmall, .accessoryCircular])
    }
}

struct StatusView: View {
    let entry: StatusEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        if family == .accessoryCircular {
            CircularStatus(on: entry.on).modifier(WidgetBackground(padded: false))
        } else {
            square.modifier(WidgetBackground())
        }
    }

    private var square: some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: entry.on ? "lock.shield.fill" : "lock.open")
                .font(.title2)
                .foregroundStyle(entry.on ? .green : .secondary)
            Text(entry.on ? "Подключено" : "Отключено").font(.headline)
            Text(entry.server).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            if #available(iOSApplicationExtension 17.0, *) {
                Toggle(isOn: entry.on, intent: TunnelToggleIntent(value: !entry.on)) { Text("VPN") }
                    .toggleStyle(WidgetToggleStyle())
            }
        }
    }
}

/// The lock screen's circle has room for the sign alone; from iOS 17 a tap on it switches the tunnel.
private struct CircularStatus: View {
    let on: Bool

    var body: some View {
        if #available(iOSApplicationExtension 17.0, *) {
            Button(intent: TunnelToggleIntent(value: !on)) { sign }.buttonStyle(.plain)
        } else {
            sign
        }
    }

    private var sign: some View {
        ZStack {
            AccessoryWidgetBackground()
            Image(systemName: on ? "lock.shield.fill" : "lock.open").font(.title2)
        }
        .accessibilityLabel(on ? Text("Подключено") : Text("Отключено"))
    }
}

/// The app's switch (MobileToggleStyle) in the colours a widget has: the app's theme is not among them. The system
/// turns it on a tap by itself.
private struct WidgetToggleStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        let on = configuration.isOn
        HStack {
            configuration.label
            Spacer(minLength: 8)
            ZStack(alignment: on ? .trailing : .leading) {
                Capsule().fill(Color.primary.opacity(on ? 0.22 : 0.08))
                    .overlay(Capsule().strokeBorder(Color.primary.opacity(on ? 0.75 : 0.35), lineWidth: 1))
                    .frame(width: 50, height: 30)
                Circle().fill(Color.primary.opacity(on ? 1 : 0.7)).frame(width: 22, height: 22).padding(.horizontal, 4)
            }
        }
    }
}

private struct WidgetBackground: ViewModifier {
    var padded = true

    func body(content: Content) -> some View {
        if #available(iOSApplicationExtension 17.0, *) {
            content.containerBackground(.fill.tertiary, for: .widget)
        } else {
            content.padding(padded ? 16 : 0)
        }
    }
}

@available(iOSApplicationExtension 18.0, *)
struct TunnelControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "RawlineTunnel", provider: TunnelValueProvider()) { on in
            ControlWidgetToggle("Rawline", isOn: on, action: TunnelToggleIntent()) { on in
                Label(on ? "Подключено" : "Отключено", systemImage: on ? "lock.shield.fill" : "lock.open")
            }
        }
        .displayName("Rawline VPN")
        .description("Включает и выключает VPN с последним сервером.")
    }
}

@available(iOSApplicationExtension 18.0, *)
struct TunnelValueProvider: ControlValueProvider {
    var previewValue: Bool { false }
    func currentValue() async throws -> Bool { await TunnelSwitch.isOn() }
}

extension TunnelToggleIntent {
    init(value: Bool) {
        self.init()
        self.value = value
    }
}
