import SwiftUI
import UIKit
import WebKit

/// The tunnel's loopback APIs (rlios config.go): the clash API for traffic and connections, and the sing-box
/// dashboard (RawlineMobile's LiveGraphs, CurrentConnections and SingBoxDashboard).
enum CoreAPI {
    static let statsPort = 19190
    static let dashboardPort = 19191

    static func request(_ path: String, method: String = "GET", secret: String) -> URLRequest {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(statsPort)\(path)")!)
        request.httpMethod = method
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        request.timeoutInterval = 5
        return request
    }

    /// Reads the clash_api secret from the running tunnel's active config when available so a
    /// restored backup or first-launch settings save never causes a 401 mismatch with the tunnel.
    static func activeSecret(fallback: String) -> String {
        guard let data = try? Data(contentsOf: AppGroup.activeConfigFile),
              let run = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let core = run["core"] as? [String: Any],
              let exp = core["experimental"] as? [String: Any],
              let clash = exp["clash_api"] as? [String: Any],
              let secret = clash["secret"] as? String, !secret.isEmpty else {
            return fallback
        }
        return secret
    }
}

/// The dashboard the build bundles (Resources `sb-dashboard`, fetched by CI like RawlineMobile's assets), copied
/// once per app version into the group container where the tunnel's api service serves it.
enum Dashboard {
    static func install() -> String? {
        guard let source = Bundle.main.url(forResource: "sb-dashboard", withExtension: nil),
              FileManager.default.fileExists(atPath: source.appendingPathComponent("index.html").path) else { return nil }
        let target = AppGroup.basePath.appendingPathComponent("sb-dashboard", isDirectory: true)
        let stamp = AppGroup.basePath.appendingPathComponent("sb-dashboard.stamp")
        let version = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "") +
            (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "")
        if FileManager.default.fileExists(atPath: target.appendingPathComponent("index.html").path),
           (try? String(contentsOf: stamp, encoding: .utf8)) == version {
            return target.path
        }
        try? FileManager.default.removeItem(at: target)
        do {
            try FileManager.default.copyItem(at: source, to: target)
            try version.write(to: stamp, atomically: true, encoding: .utf8)
        } catch {
            return nil
        }
        return target.path
    }

    static var bundled: Bool { Bundle.main.url(forResource: "sb-dashboard", withExtension: nil) != nil }
}

@MainActor
final class StatsModel: ObservableObject {
    struct Point: Identifiable { let id: Int; let up: Double; let down: Double }
    struct Connection: Identifiable {
        let id: String
        let host: String
        let network: String
        let chain: String
        let rule: String
        let up: Int64
        let down: Int64
        let start: Date?
        /// The address without the port.
        let site: String
        /// When it was last seen, for one that has ended.
        var closed: Date?
    }

    @Published var up: Double = 0
    @Published var down: Double = 0
    @Published var history: [Point] = []
    @Published var totalUp: Int64 = 0
    @Published var totalDown: Int64 = 0
    @Published var connections: [Connection] = []
    /// Those that ended within the last ten seconds (Rawline's "Show recently closed connections").
    @Published private(set) var closed: [Connection] = []
    private static let closedKept: TimeInterval = 10
    /// The next list is the first since the start.
    private var resumed = true
    @Published var error: String?
    /// The connections have been read at least once.
    @Published private(set) var loaded = false
    private var tasks: [Task<Void, Never>] = []
    private var tick = 0
    /// What the screens that show the list saw last: they open with it while the tunnel is asked again.
    private struct Seen { let connections: [Connection]; let history: [Point]; let totalUp: Int64; let totalDown: Int64 }
    private static var seen: Seen?

    init(resuming: Bool = false) {
        guard resuming, let seen = Self.seen else { return }
        (connections, history, totalUp, totalDown) = (seen.connections, seen.history, seen.totalUp, seen.totalDown)
        tick = seen.history.last?.id ?? 0
        loaded = true
    }

    /// Another connection has nothing of the last one's.
    static func forget() { seen = nil }

    /// `connections` false: the speed alone. The tunnel writes out every connection for each read of the list,
    /// memory it is short of, so only the screens that show the list ask for it.
    func start(secret: String, connections: Bool = true) {
        stop()
        let effective = CoreAPI.activeSecret(fallback: secret)
        tasks.append(Task { [weak self] in await self?.traffic(secret: effective) })
        guard connections else { return }
        tasks.append(Task { [weak self] in
            while !Task.isCancelled {
                await self?.loadConnections(secret: effective)
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        })
    }

    func stop() {
        tasks.forEach { $0.cancel() }
        tasks = []
        // Those open now may be long gone by the next start: none of them "just closed" then.
        if !closed.isEmpty { closed = [] }
        resumed = true
        // No tunnel, no speed: the last figures do not stay on the screen.
        if up != 0 { up = 0 }
        if down != 0 { down = 0 }
    }

    static let unavailable = String(localized: "Статистика недоступна: VPN не подключён или статистика выключена в настройках")

    private func traffic(secret: String) async {
        while !Task.isCancelled {
            do {
                let (bytes, response) = try await URLSession.shared.bytes(for: CoreAPI.request("/traffic", secret: secret))
                if let http = response as? HTTPURLResponse, http.statusCode != 200 { throw URLError(.badServerResponse) }
                error = nil
                for try await line in bytes.lines {
                    guard let doc = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { continue }
                    up = (doc["up"] as? NSNumber)?.doubleValue ?? 0
                    down = (doc["down"] as? NSNumber)?.doubleValue ?? 0
                    tick += 1
                    history.append(Point(id: tick, up: up, down: down))
                    if history.count > 60 { history.removeFirst(history.count - 60) }
                }
                // The stream ended (the core restarted): reconnect after a pause, not in a busy loop.
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            } catch {
                if Task.isCancelled { return }
                self.error = Self.unavailable
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    private static let isoFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let isoPlain = ISO8601DateFormatter()

    private func loadConnections(secret: String) async {
        guard let (data, response) = try? await URLSession.shared.data(for: CoreAPI.request("/connections", secret: secret)),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            if !loaded { error = Self.unavailable }
            return
        }
        error = nil
        totalUp = (doc["uploadTotal"] as? NSNumber)?.int64Value ?? 0
        totalDown = (doc["downloadTotal"] as? NSNumber)?.int64Value ?? 0
        let iso = Self.isoFraction, plainISO = Self.isoPlain
        let fresh: [Connection] = (doc["connections"] as? [[String: Any]] ?? []).map { c in
            let meta = c["metadata"] as? [String: Any] ?? [:]
            let host = [meta["host"], meta["destinationIP"]].compactMap { $0 as? String }.first { !$0.isEmpty } ?? "?"
            let port = (meta["destinationPort"] as? String) ?? (meta["destinationPort"] as? NSNumber)?.stringValue ?? ""
            return Connection(id: c["id"] as? String ?? UUID().uuidString, host: port.isEmpty ? host : "\(host):\(port)",
                              network: (meta["network"] as? String ?? "").uppercased(),
                              chain: (c["chains"] as? [String] ?? []).reversed().joined(separator: " → "),
                              rule: c["rule"] as? String ?? "", up: (c["upload"] as? NSNumber)?.int64Value ?? 0,
                              down: (c["download"] as? NSNumber)?.int64Value ?? 0,
                              start: (c["start"] as? String).flatMap { iso.date(from: $0) ?? plainISO.date(from: $0) }, site: host)
        }.sorted { ($0.start ?? .distantPast) > ($1.start ?? .distantPast) }
        let now = Date(), open = Set(fresh.map(\.id))
        let ended = (resumed ? [] : connections).filter { !open.contains($0.id) }.map { item -> Connection in
            var item = item
            item.closed = now
            return item
        }
        let kept = ended + closed.filter { !open.contains($0.id) && now.timeIntervalSince($0.closed ?? .distantPast) < Self.closedKept }
        // Published only when it changes: the figures of the open ones redraw the list anyway.
        if !kept.isEmpty || !closed.isEmpty { closed = Array(kept.prefix(200)) }
        resumed = false
        connections = fresh
        loaded = true
        Self.seen = Seen(connections: fresh, history: history, totalUp: totalUp, totalDown: totalDown)
    }

    func close(_ id: String?, secret: String) async {
        let effective = CoreAPI.activeSecret(fallback: secret)
        let path = id.map { "/connections/\($0)" } ?? "/connections"
        _ = try? await URLSession.shared.data(for: CoreAPI.request(path, method: "DELETE", secret: effective))
        await loadConnections(secret: effective)
    }

    /// False when the tunnel did not take one of them.
    func close(_ ids: [String], secret: String) async -> Bool {
        let effective = CoreAPI.activeSecret(fallback: secret)
        var closed = true
        for id in ids {
            let reply = try? await URLSession.shared.data(for: CoreAPI.request("/connections/\(id)", method: "DELETE", secret: effective))
            if !(200..<300).contains((reply?.1 as? HTTPURLResponse)?.statusCode ?? 0) { closed = false }
        }
        await loadConnections(secret: effective)
        return closed
    }

    static func rate(_ bytes: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary) + "/s"
    }

    static func size(_ bytes: Int64) -> String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .binary) }
}

struct StatsView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @StateObject private var model = StatsModel(resuming: true)
    @State private var filter = ""
    @AppStorage("show-closed-connections") private var showClosed = true

    /// Known before the tunnel is asked, or the line would push the rows down a moment after the screen opens.
    private var message: String? {
        guard !model.loaded, vpn.status != .connected || !store.settings.stats else { return model.error }
        return StatsModel.unavailable
    }

    var body: some View {
        List {
            if let message {
                Text(message).font(.footnote).foregroundStyle(.secondary)
            }
            Section("Скорость") {
                HStack {
                    Label(StatsModel.rate(model.down), systemImage: "arrow.down")
                    Spacer()
                    Label(StatsModel.rate(model.up), systemImage: "arrow.up")
                }
                TrafficGraph(points: model.history).frame(height: 120)
                LabeledContent("Всего загружено", value: StatsModel.size(model.totalDown))
                LabeledContent("Всего отправлено", value: StatsModel.size(model.totalUp))
            }
            Section {
                ForEach((model.connections + (showClosed ? model.closed : [])).filter { filter.isEmpty || $0.host.localizedCaseInsensitiveContains(filter) }) { c in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(c.host).font(.callout).lineLimit(1)
                        Text([c.network, c.chain, c.rule].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        Text("↓ \(StatsModel.size(c.down))  ↑ \(StatsModel.size(c.up))").font(.caption2).foregroundStyle(.secondary)
                    }
                    .opacity(c.closed == nil ? 1 : 0.45)
                    .swipeActions {
                        if c.closed == nil {
                            Button("Закрыть", role: .destructive) { Task { await model.close(c.id, secret: store.settings.apiSecret) } }
                        }
                    }
                }
            } header: {
                Text("Соединения (\(model.connections.count))")
            } footer: {
                if !model.connections.isEmpty {
                    Button("Закрыть все", role: .destructive) { Task { await model.close(nil, secret: store.settings.apiSecret) } }
                }
            }
        }
        .searchable(text: $filter, prompt: "Адрес")
        .mobileForm()
        .navigationTitle("Статистика")
        .toolbar(.visible, for: .navigationBar)
        .toolbar {
            if store.settings.dashboard {
                NavigationLink { DashboardView() } label: { Image(systemName: "gauge.with.dots.needle.67percent") }
            }
        }
        .onAppear { model.start(secret: store.settings.apiSecret) }
        .onDisappear { model.stop() }
    }
}

/// Download and upload over the last minute.
struct TrafficGraph: View {
    let points: [StatsModel.Point]

    var body: some View {
        GeometryReader { geo in
            let peak = max(points.map { max($0.up, $0.down) }.max() ?? 1, 1)
            ZStack {
                path(\.down, peak: peak, size: geo.size).stroke(Color.accentColor, lineWidth: 2)
                path(\.up, peak: peak, size: geo.size).stroke(Color.orange, lineWidth: 1.5)
            }
        }
        .accessibilityLabel("График скорости")
    }

    private func path(_ key: KeyPath<StatsModel.Point, Double>, peak: Double, size: CGSize) -> Path {
        Path { p in
            guard points.count > 1 else { return }
            let step = size.width / CGFloat(59)
            let offset = CGFloat(60 - points.count) * step
            for (i, point) in points.enumerated() {
                let x = offset + CGFloat(i) * step
                let y = size.height * (1 - CGFloat(point[keyPath: key] / peak))
                if i == 0 { p.move(to: CGPoint(x: x, y: y)) } else { p.addLine(to: CGPoint(x: x, y: y)) }
            }
        }
    }
}

/// The sing-box dashboard in a web view; only loopback pages load.
struct DashboardView: View {
    @EnvironmentObject private var store: ProfileStore

    var body: some View {
        DashboardWeb(url: URL(string: "http://127.0.0.1:\(CoreAPI.dashboardPort)/")!, secret: store.settings.apiSecret)
            .navigationTitle("Дашборд sing-box")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                Button { UIPasteboard.general.string = store.settings.apiSecret } label: { Image(systemName: "key") }
                    .accessibilityLabel("Скопировать секрет")
            }
    }
}

struct DashboardWeb: UIViewRepresentable {
    let url: URL
    let secret: String

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.load(URLRequest(url: url))
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate {
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            decisionHandler(action.request.url?.host == "127.0.0.1" ? .allow : .cancel)
        }
    }
}
