import SwiftUI

/// What the running tunnel reports every second or two. Only the small views below watch it: the server list used
/// to be drawn anew with every speed figure, and scrolled in jerks while connected.
@MainActor
final class HomeLive: ObservableObject {
    @Published private(set) var memory: TunnelMemory?
    @Published private(set) var transports: [TransportState] = []

    func show(transports list: [TransportState]) { if list != transports { transports = list } }
    func show(memory value: TunnelMemory?) { if value?.text != memory?.text { memory = value } }
    func clear() {
        show(transports: [])
        show(memory: nil)
    }
}

/// The connect orb with its captions: the state, the time, the subscription and the server, the tunnel's memory.
struct HomeOrb: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.palette) private var palette
    @ObservedObject var live: HomeLive
    @ObservedObject var layout: MobileHomeLayout
    let toggle: () -> Void
    let openConnections: () -> Void
    let openAutoSelect: () -> Void

    private var connected: Bool { vpn.status == .connected }
    private var connecting: Bool { vpn.switching || [.connecting, .reasserting, .disconnecting].contains(vpn.status) }

    var body: some View {
        VStack(spacing: 6) {
            OrbButton(connected: connected, connecting: connecting,
                      enabled: connected || connecting || (store.selected != nil && store.selected?.supported != false), action: toggle)
                .frame(width: layout.orbSize, height: layout.orbSize)
                .padding(.top, 10)
                .padding(.bottom, -layout.orbSize * 0.26)
            // RawlineMobile's orb text: the status 13, the time 16 bold, the subscription and server 12. While
            // connected a tap on it opens the current connections (openConnections).
            VStack(spacing: 6) {
                Text(caption)
                    .font(.geologica(13)).foregroundStyle(palette.muted)
                    .contentTransition(.opacity)
                    .id(caption)
                    .transition(.opacity)
                if connected, let since = vpn.connectedDate { ConnectionTimer(since: since) }
                if let selected = store.selected { server(selected) }
            }
            .contentShape(Rectangle())
            .onTapGesture { if connected { openConnections() } }
            .accessibilityAction(named: Text("Соединения")) { if connected { openConnections() } }
            if connected, let memory = live.memory {
                Label(memory.text, systemImage: "cpu")
                    .labelStyle(TightLabel())
                    .font(.geologica(12)).monospacedDigit().foregroundStyle(palette.muted)
            }
            if connected, store.selected?.type == "urltest" {
                Button(action: openAutoSelect) {
                    Label("Автовыбор: состояние", systemImage: "bolt.horizontal.circle").font(.geologica(14))
                }
                .foregroundStyle(palette.accent)
                .disabled(!store.settings.stats)
            }
        }
        .frame(maxWidth: .infinity)
        // The captions fade in and out with the state, as the orb eases.
        .animation(.easeInOut(duration: 0.25), value: vpn.status)
        .animation(.easeInOut(duration: 0.25), value: caption)
    }

    /// One line, "subscription  ·  server", as RawlineMobile draws it; two lines only when it does not fit.
    private func server(_ selected: StoredProfile) -> some View {
        let group = selected.group.flatMap { g in store.db.subscriptions.first { $0.id.uuidString == g }?.name } ?? String(localized: "Список серверов")
        let split = CountryFlags.split(selected.name)
        let server = HStack(spacing: 5) {
            FlagBadge(flag: split.flag).frame(width: 13, height: 13)
            Text(split.rest).foregroundStyle(palette.text).lineLimit(1)
        }
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 0) {
                Text(group + "  ·  ").foregroundStyle(palette.muted).lineLimit(1).fixedSize()
                server.fixedSize()
            }
            VStack(spacing: 3) {
                Text(group).foregroundStyle(palette.muted).lineLimit(1)
                server
            }
        }
        .font(.geologica(12))
        .padding(.horizontal, 24)
    }

    /// RawlineMobile's caption under the orb: the native transport's step while it connects (MRTT and CSQTT in
    /// their original apps' words), then "connected"; "stopping" while it goes down.
    private var caption: String {
        if vpn.status == .disconnecting { return String(localized: "Выключение…") }
        guard connected || connecting else { return String(localized: "Нажмите для подключения") }
        if let state = live.transports.first(where: { $0.error.isEmpty }) {
            let steps = ["mrtt", "csqtt"].contains(state.kind)
            let settled = connected && vpn.connectedDate.map { Date().timeIntervalSince($0) > 4 } == true
            if !(settled && state.stage == "preparing") {
                switch state.stage {
                case "authorizing": return steps ? String(localized: "Получение TURN-кредов") : String(localized: "Авторизация VK…")
                case "captcha": return steps ? String(localized: "Решение Smart Captcha") : String(localized: "Подтверждение VK…")
                case "waiting_vk": return String(localized: "Ожидание VK…")
                case "connecting": return steps ? String(localized: "Подключение через TURN") : String(localized: "Подключение…")
                case "handshake": return steps ? String(localized: "Handshake с сервером") : String(localized: "Подключение…")
                case "workers": return steps ? String(localized: "Активация воркеров") : String(localized: "Подключение…")
                case "reconnecting": return String(localized: "Переподключение…")
                case "preparing": return String(localized: "Подключение…")
                default: break
                }
            }
        }
        if vpn.status == .reasserting { return String(localized: "Переподключение…") }
        return connected ? String(localized: "Подключено") : String(localized: "Подключение…")
    }
}

/// How long the tunnel has been up. Each figure has a place of its own, as wide as any other: the line neither
/// shakes from second to second nor is cut to "00:00:…" while the captions around it fade.
struct ConnectionTimer: View {
    let since: Date
    @ScaledMetric(relativeTo: .body) private var digit: CGFloat = 11
    @ScaledMetric(relativeTo: .body) private var colon: CGFloat = 5.5

    var body: some View {
        TimelineView(.periodic(from: since, by: 1)) { context in
            let text = Self.elapsed(context.date.timeIntervalSince(since))
            HStack(spacing: 0) {
                ForEach(Array(text.enumerated()), id: \.offset) { _, c in
                    Text(String(c)).fixedSize().frame(width: c == ":" ? colon : digit)
                }
            }
            .font(.geologica(16, .bold))
            .transaction { $0.animation = nil }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(text)
        }
        .fixedSize()
        .transition(.opacity)
    }

    static func elapsed(_ t: TimeInterval) -> String {
        let s = max(0, Int(t))
        return String(format: "%02d:%02d:%02d", s / 3600, s / 60 % 60, s % 60)
    }
}

/// The speed figures beside the connection's check.
struct HomeSpeed: View {
    @Environment(\.palette) private var palette
    @ObservedObject var stats: StatsModel

    var body: some View {
        HStack(spacing: 28) {
            Label(Self.rate(stats.down), systemImage: "arrow.down")
            Label(Self.rate(stats.up), systemImage: "arrow.up")
        }
        .labelStyle(TightLabel())
        .font(.geologica(15)).foregroundStyle(palette.muted).monospacedDigit()
        .lineLimit(1)
    }

    static func rate(_ bytes: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary).replacingOccurrences(of: "bytes", with: "B") + "/s"
    }
}

/// The failures under the list: the tunnel's own, then the native transports' (their steps go in the caption).
struct HomeDiagnostics: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.palette) private var palette
    @ObservedObject var live: HomeLive

    var body: some View {
        if let error = vpn.lastError {
            Text(error).font(.geologica(13)).foregroundStyle(palette.bad).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 24).padding(.top, 12)
        }
        ForEach(live.transports.filter { !$0.error.isEmpty }, id: \.self) { state in
            Text(state.text).font(.geologica(12)).monospacedDigit().foregroundStyle(palette.bad)
                .multilineTextAlignment(.center).padding(.horizontal, 24)
        }
    }
}

/// RawlineMobile's CurrentConnectionsFragment: the running tunnel's connections in glass rows, the busiest first,
/// each with where it goes (the server's own name instead of "proxy") and its traffic. iOS tells a VPN no app
/// names, so a site takes the app's place: its connections open inside its row.
struct CurrentConnectionsView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var phase
    @StateObject private var model = StatsModel(resuming: true)
    @State private var expanded: Set<String> = []
    @AppStorage("show-closed-connections") private var showClosed = true
    @State private var choosing = false
    @State private var held: HeldConnections?

    private struct Site: Identifiable {
        let id: String
        let connections: [StatsModel.Connection]
        var open: Int { connections.filter { $0.closed == nil }.count }
        var up: Int64 { connections.reduce(0) { $0 + $1.up } }
        var down: Int64 { connections.reduce(0) { $0 + $1.down } }
    }

    private var sites: [Site] {
        Dictionary(grouping: model.connections + (showClosed ? model.closed : []), by: \.site).map { Site(id: $0.key, connections: $0.value) }
            .sorted { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
    }

    private var message: String? {
        guard vpn.status == .connected else { return String(localized: "Подключитесь к профилю, чтобы увидеть его соединения.") }
        guard store.settings.stats else {
            return String(localized: "Данные о соединениях недоступны: включите «Статистика туннеля» в основных настройках и переподключитесь.")
        }
        guard model.loaded else {
            return model.error == nil ? String(localized: "Подключение…") : String(localized: "Данные о соединениях недоступны")
        }
        return model.connections.isEmpty && (!showClosed || model.closed.isEmpty) ? String(localized: "Нет активных соединений") : nil
    }

    var body: some View {
        MobileScreen {
            if let message {
                Text(message).font(.geologica(15)).foregroundStyle(palette.muted).multilineTextAlignment(.center).padding(32)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) { ForEach(sites) { row($0) } }
                        .padding(.horizontal, 16).padding(.vertical, 8)
                }
            }
        }
        .navigationTitle("Соединения")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.visible, for: .navigationBar)
        .toolbar {
            Button { choosing = true } label: { Image(systemName: "ellipsis.circle") }
        }
        .sheet(isPresented: $choosing) {
            SwitchSheet(title: Text("Соединения")) { Toggle("Показывать недавно закрытые", isOn: $showClosed) }.mobileThemed()
        }
        .sheet(item: $held) { held in
            ConnectionMenu(held: held, close: closeConnections) { all in
                expanded = all ? Set(sites.map(\.id)) : []
            }
            .mobileThemed()
        }
        .onAppear(perform: follow)
        .onDisappear { model.stop() }
        .onChange(of: vpn.status) { _ in follow() }
        .onChange(of: phase) { _ in follow() }
    }

    private func follow() {
        if vpn.status == .connected, store.settings.stats, phase != .background {
            model.start(secret: store.settings.apiSecret)
        } else {
            model.stop()
        }
    }

    /// The site and each of its connections are rows of their own to touch: holding one lights and opens it alone.
    private func row(_ site: Site) -> some View {
        let open = expanded.contains(site.id)
        let routes = Set(site.connections.map { route($0) })
        let toggle = { if open { expanded.remove(site.id) } else { expanded.insert(site.id) } }
        return VStack(alignment: .leading, spacing: 0) {
            HoldRow(tap: toggle) {
                held = HeldConnections(host: site.id, rule: "", open: site.connections.filter { $0.closed == nil }.map(\.id), whole: true)
            } content: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(open ? "▾" : "▸")  \(site.id) (\(site.open))").font(.geologica(15, .bold)).lineLimit(1)
                    Text([routes.count == 1 ? routes.first ?? "" : "", Self.traffic(site.up, site.down)].filter { !$0.isEmpty }.joined(separator: "  ·  "))
                        .font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(2)
                }
                .padding(.horizontal, 14).padding(.vertical, 9)
            }
            if open {
                ForEach(site.connections) { c in
                    Rectangle().fill(palette.muted.opacity(0.2)).frame(height: 1).padding(.horizontal, 14)
                    HoldRow(tap: toggle) {
                        held = HeldConnections(host: c.site, rule: c.rule, open: c.closed == nil ? [c.id] : [], whole: false)
                    } content: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(c.closed == nil ? c.host : c.host + " · " + String(localized: "закрыто")).font(.geologica(14)).lineLimit(1)
                                .foregroundStyle(c.closed == nil ? palette.text : palette.muted)
                            Text([c.network, route(c), Self.traffic(c.up, c.down)].filter { !$0.isEmpty }.joined(separator: "  ·  "))
                                .font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(2)
                        }
                        .padding(.horizontal, 14).padding(.vertical, 8)
                    }
                }
            }
        }
        .multilineTextAlignment(.leading)
        .clipShape(RoundedRectangle(cornerRadius: MobilePalette.row))
        .glass(MobilePalette.row)
        .opacity(site.open > 0 ? 1 : 0.5)
        .foregroundStyle(palette.text)
    }

    private func closeConnections(_ ids: [String]) {
        Task {
            if await !model.close(ids, secret: store.settings.apiSecret) { store.message = String(localized: "Не удалось закрыть соединение") }
        }
    }

    /// The connection's way, by the servers' names.
    private func route(_ c: StatsModel.Connection) -> String { VPNController.routeTitle(c.chain, selected: store.selected?.name) }

    private static func traffic(_ up: Int64, _ down: Int64) -> String { "↑ \(StatsModel.size(up))  ↓ \(StatsModel.size(down))" }
}

/// How tall each kind of FittedSheet was.
@MainActor
private enum SheetHeights { static var last: [ObjectIdentifier: CGFloat] = [:] }

/// A sheet as tall as what it holds, from the bottom edge up (RawlineMobile's MobileSheetDialog); a long list opens
/// at two thirds of the screen and can be pulled to the top.
struct FittedSheet<Content: View>: View {
    let content: () -> Content
    @State private var height: CGFloat

    /// It opens as tall as the same sheet was last time, not at a height that is put right in front of the user.
    init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
        _height = State(initialValue: SheetHeights.last[ObjectIdentifier(Content.self)] ?? 340)
    }

    private func measured(_ value: CGFloat) {
        height = value
        SheetHeights.last[ObjectIdentifier(Content.self)] = value
    }

    private var most: CGFloat { UIScreen.main.bounds.height * 0.66 }

    var body: some View {
        MobileScreen {
            ScrollView {
                content().background(GeometryReader { box in
                    Color.clear
                        .onAppear { measured(box.size.height) }
                        .onChange(of: box.size.height) { measured($0) }
                })
            }
            .bouncesWhenLonger()
        }
        .presentationDetents(height > most ? [.height(most), .large] : [.height(max(160, height))])
        .presentationDragIndicator(.visible)
    }
}

/// A row's menu (held and let go): the actions as glass rows, as RawlineMobile's sheets list them.
struct SheetRowStyle: ButtonStyle {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.geologica(16, .bold))
            .foregroundStyle(configuration.role == .destructive ? palette.bad : palette.text)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 18).frame(minHeight: 54)
            .glass(MobilePalette.row)
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}
