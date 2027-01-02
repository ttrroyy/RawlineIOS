import RawlineCore
import SwiftUI

/// WARP identities of their own (RawlineMobile's WarpProfiles): ordinary WireGuard and MASQUE profiles, for chains
/// and as the target of routing rules.
enum WarpProfiles {
    /// Cloudflare's own key and address (the key up to its first slash, which JSON may escape).
    private static let marks = ["bmXOC+F1FxEMF9dyiK2H5", ".cloudflareclient.com"]

    /// The profile's own traffic leaves through WARP: it is one, or its chain holds one.
    static func usesWarp(_ profile: StoredProfile) -> Bool {
        switch profile.type {
        case "masque": return true
        case "wireguard", "amneziawg": return marks.contains { profile.json.contains($0) }
        case "chain": return profile.json.contains("\"masque\"") || marks.contains { profile.json.contains($0) }
        default: return false
        }
    }

    static func isWarp(_ profile: StoredProfile) -> Bool { profile.type != "chain" && usesWarp(profile) }

    static func modeName(_ profile: StoredProfile) -> String {
        if let region = handshakeRegion(profile) {
            return opensThroughServer(profile)
                ? String(localized: "MASQUE · \(region) (регион через Psiphon, трафик напрямую)")
                : String(localized: "MASQUE · \(region) (весь трафик через Psiphon)")
        }
        if opensThroughServer(profile) { return String(localized: "MASQUE (регион через сервер, трафик напрямую)") }
        return profile.type == "masque" ? "MASQUE" : profile.json.contains("\"amnezia_wg\"") || profile.json.contains("\"jc\"") ? "AmneziaWG" : "WireGuard"
    }

    static func handshakeRegion(_ profile: StoredProfile) -> String? {
        guard let raw = (ProfileFormFields.object(profile.json)?["outbound"] as? [String: Any])?["handshake_region"] as? String else { return nil }
        let code = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return code.count == 2 ? code : nil
    }

    /// The server before it only opens its tunnel; the traffic goes directly.
    static func opensThroughServer(_ profile: StoredProfile) -> Bool {
        (ProfileFormFields.object(profile.json)?["outbound"] as? [String: Any])?["detour_handshake_only"] as? Bool == true
    }

    /// Where it connects: the endpoint of its peer or of its server.
    static func address(_ profile: StoredProfile) -> String {
        guard let outbound = ProfileFormFields.object(profile.json)?["outbound"] as? [String: Any] else { return "" }
        let peer = (outbound["peers"] as? [[String: Any]])?.first
        guard let host = peer?["address"] as? String ?? outbound["server"] as? String, !host.isEmpty else { return "" }
        let port = (peer?["port"] ?? outbound["server_port"]) as? Int
        return (host.contains(":") ? "[\(host)]" : host) + (port.map { ":\($0)" } ?? "")
    }

    static func nextName(_ taken: [String]) -> String {
        var number = 1
        while taken.contains("WARP \(number)") { number += 1 }
        return "WARP \(number)"
    }

    /// The registered profile under the user's name, in its share link too.
    static func named(_ json: String, _ name: String) -> String {
        guard var item = ProfileFormFields.object(json) else { return json }
        item["name"] = name
        if let link = item["link"] as? String, !link.isEmpty {
            let fragment = name.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? ""
            item["link"] = (link.firstIndex(of: "#").map { String(link[..<$0]) } ?? link) + "#" + fragment
        }
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return json }
        return String(data: data, encoding: .utf8) ?? json
    }
}

/// WARP for everything (Rawline's "Enable WARP"): the selected server first, Cloudflare after it.
enum GlobalWarp {
    static func profile(_ id: UUID?, in profiles: [StoredProfile]) -> StoredProfile? {
        profiles.first { $0.id == id && $0.supported && WarpProfiles.isWarp($0) }
    }
}

/// The orange cloud beside a server: its traffic leaves through Cloudflare WARP.
struct WarpMark: View {
    var size: CGFloat = 12

    var body: some View {
        Image(systemName: "cloud.fill").font(.system(size: size))
            .foregroundStyle(Color(red: 246 / 255, green: 130 / 255, blue: 31 / 255))
            .accessibilityLabel("Трафик идёт через Cloudflare WARP")
    }
}

/// Opens a page through a WARP, directly or behind a server, in the app process. What does not connect here is never put
/// into the list.
@MainActor
enum WarpCheck {
    enum Outcome: Equatable {
        case connected(Int), failed
        /// The running tunnel holds the session of the WARP or of the server.
        case busy
    }

    private final class Result { var latency: Int? }

    /// `wanted` is asked right before the test starts: the window may be gone by then.
    static func run(_ warp: String, through server: StoredProfile?, settings: VPNSettings, wanted: () -> Bool = { true }) async -> Outcome {
        if let own = StoredProfile.fromParserOutput("[" + warp + "]", group: nil).first, ProfileStore.heldByTunnel(own) { return .busy }
        var json = warp
        if let server {
            if ProfileStore.heldByTunnel(server) { return .busy }
            guard let first = await VPNController.testJSON([server]).first else { return .failed }
            var error: NSError?
            json = RliosNewGroupJSON("chain", "WARP", "[" + first + "," + warp + "]", &error)
            guard error == nil, var chain = ProfileFormFields.object(json) else { return .failed }
            // The server's account is the whole chain's.
            let fields = ProfileFormFields.object(first) ?? [:]
            for key in ["test_vk_account", "test_max_account"] { chain[key] = fields[key] }
            guard let data = try? JSONSerialization.data(withJSONObject: chain) else { return .failed }
            json = String(decoding: data, as: UTF8.self)
        }
        guard wanted() else { return .failed }
        let result = Result()
        var kept: URLTestCallback?
        let minSeconds = warp.contains("\"handshake_region\"") ? 30
            : warp.contains("\"detour_handshake_only\":true") || warp.contains("\"detour_handshake_only\": true") ? 20 : 12
        let timeout = Int32(max(minSeconds, min(45, settings.testTimeout)) * 1000)
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            let callback = URLTestCallback(onResult: { _, ms in if ms >= 0 { result.latency = ms } }, onDone: { done.resume() })
            kept = callback
            var error: NSError?
            if !RliosWarpTest("[" + json + "]", settings.json, settings.testURL, timeout, callback, &error) { done.resume() }
        }
        _ = kept
        return result.latency.map(Outcome.connected) ?? .failed
    }

    static func text(_ outcome: Outcome) -> String {
        switch outcome {
        case .connected(let ms): return String(localized: "\(ms) мс")
        case .failed: return String(localized: "не подключается")
        case .busy: return String(localized: "занят туннелем")
        }
    }
}

/// Makes a new WARP: registers it, checks it for real and only then hands it over. One window registers a device once
/// per kind of tunnel, however often the user tries again.
@MainActor
final class WarpMaker: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var status: String?
    @Published private(set) var problem: String?
    /// A registered WARP that did not connect directly: the address search can start from it.
    @Published private(set) var draft: String?
    private var identities: [String: String] = [:]
    private var run = 0

    static let kinds: [(id: String, title: String, about: LocalizedStringKey)] = [
        ("auto", "", "Попробует все три вида и добавит первый, который подключился."),
        ("wireguard", "WireGuard", "Самый быстрый, но в некоторых сетях его блокируют."),
        ("amnezia", "AmneziaWG", "Тот же WireGuard с маскировкой: помогает, когда обычный блокируют."),
        ("masque", "MASQUE", "Похож на обычный HTTPS. Только он может сменить регион через сервер и при этом пускать трафик напрямую."),
    ]

    /// The profile of the first kind that opened a page; nil with `problem` set, or when the window was closed. With
    /// `handshakeOnly` the server only opens a MASQUE tunnel.
    func make(_ kind: String, through server: StoredProfile?, handshakeOnly: Bool, handshakeRegion: String = "",
              masqueSni: String = "", masquePort: Int = 0, masqueHttpVersion: Int = 0,
              settings: VPNSettings, registration: String) async -> String? {
        run += 1
        let mine = run
        (running, problem, draft, status) = (true, nil, nil, nil)
        defer { if run == mine { (running, status) = (false, nil) } }
        // Neither the registration nor the check can use it, and the request does not go another way.
        if let server, ProfileStore.heldByTunnel(server) {
            problem = Self.busyText(server)
            return nil
        }
        var first: String?
        var busy = false
        for kind in kind == "auto" ? ["wireguard", "amnezia", "masque"] : [kind] {
            let title = Self.kinds.first { $0.id == kind }?.title ?? kind
            let tunnel = kind == "masque" ? "masque" : "wireguard"
            if identities[tunnel] == nil {
                status = String(localized: "Регистрирую WARP в Cloudflare…")
                // Only the way the user chose, the server or directly: a failure is said, never tried the other way.
                var way = ""
                if let server {
                    guard let json = await VPNController.testJSON([server]).first, run == mine else { return nil }
                    way = json
                }
                let options = settings.json, chosen = way
                let answer = await Task.detached { () -> String? in
                    var error: NSError?
                    let identity = RliosRegisterWarpIdentity(tunnel, registration, chosen, options, &error)
                    if let error { NSLog("warp registration: %@", error.localizedDescription) }
                    return error == nil && !identity.isEmpty ? identity : nil
                }.value
                // Kept for the next attempt even when the window has been left meanwhile.
                if let answer { identities[tunnel] = answer }
                guard run == mine else { return nil }
            }
            guard let identity = identities[tunnel] else {
                // Without one registration the next kind has nothing to go on either.
                if first == nil { break }
                continue
            }
            var error: NSError?
            let region = handshakeRegion.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let explicitSni = masqueSni.trimmingCharacters(in: .whitespacesAndNewlines)
            let explicitPort = (1...65535).contains(masquePort) ? masquePort : 0
            let explicitHttp = (masqueHttpVersion == 2 || masqueHttpVersion == 3) ? masqueHttpVersion : 0
            // Without a server Psiphon only gives the region: the traffic goes directly.
            let effectiveHandshakeOnly = handshakeOnly || (kind == "masque" && !region.isEmpty && server == nil)
            var profile = RliosWarpProfileJSON(kind, identity, effectiveHandshakeOnly, &error)
            guard error == nil, !profile.isEmpty else { continue }
            if kind == "masque" {
                if !region.isEmpty, let withReg = Self.withHandshakeRegion(profile, region, keepHandshakeOnly: effectiveHandshakeOnly) {
                    profile = withReg
                }
                if !explicitSni.isEmpty, let withSni = Self.withMasqueSni(profile, explicitSni, force: true) {
                    profile = withSni
                } else if (!region.isEmpty || server == nil), let withSni = Self.withMasqueSni(profile, "masque.cloudflareclient.com", force: true) {
                    // Direct to Cloudflare or through Psiphon, NO-SNI gets handshake_failure while masque.cloudflareclient.com succeeds.
                    profile = withSni
                }
                if explicitPort > 0, let withPort = Self.withMasquePort(profile, explicitPort) {
                    profile = withPort
                }
                if explicitHttp == 2, region.isEmpty, !effectiveHandshakeOnly, let h2 = Self.withMasqueHttp2(profile, port: explicitPort > 0 ? explicitPort : 443) {
                    profile = h2
                } else if explicitHttp == 3, let h3 = Self.withMasqueHttp3(profile) {
                    profile = h3
                }
            }
            status = (!region.isEmpty && server != nil) ? String(localized: "Проверяю подключение через «\(server!.name)» → Psiphon (\(region)): \(title)…")
                : !region.isEmpty ? String(localized: "Проверяю подключение через Psiphon (\(region)): \(title)…")
                : server.map { String(localized: "Проверяю подключение через «\($0.name)»: \(title)…") }
                ?? String(localized: "Проверяю подключение: \(title)…")
            let outcome = await WarpCheck.run(profile, through: server, settings: settings, wanted: { run == mine })
            guard run == mine else { return nil }
            if case .connected = outcome { return profile }
            if outcome == .busy { busy = true }
            if kind == "masque", outcome == .failed {
                if explicitSni.isEmpty {
                    let preferSni = !region.isEmpty || server == nil
                    let altSni = preferSni ? "" : "masque.cloudflareclient.com"
                    if let withSni = Self.withMasqueSni(profile, altSni, force: true) {
                        status = altSni.isEmpty
                            ? String(localized: "Проверяю MASQUE (без SNI)…")
                            : (server.map { String(localized: "Проверяю подключение через «\($0.name)»: \(title) (SNI)…") }
                                ?? String(localized: "Проверяю подключение: \(title) (SNI)…"))
                        let sniOutcome = await WarpCheck.run(withSni, through: server, settings: settings, wanted: { run == mine })
                        guard run == mine else { return nil }
                        if case .connected = sniOutcome { return withSni }
                        if sniOutcome == .busy { busy = true }
                    }
                }
                if !busy, explicitHttp == 0, !effectiveHandshakeOnly, region.isEmpty, let h2 = Self.withMasqueHttp2(profile, port: explicitPort > 0 ? explicitPort : 443) {
                    status = server.map { String(localized: "Проверяю подключение через «\($0.name)»: \(title) (HTTP/2 TCP)…") }
                        ?? String(localized: "Проверяю подключение: \(title) (HTTP/2 TCP)…")
                    let h2Outcome = await WarpCheck.run(h2, through: server, settings: settings, wanted: { run == mine })
                    guard run == mine else { return nil }
                    if case .connected = h2Outcome { return h2 }
                    if h2Outcome == .busy { busy = true }
                }
                if !busy, explicitPort == 0, region.isEmpty, let alt = Self.withMasquePort(profile, 2408) {
                    status = server.map { String(localized: "Проверяю подключение через «\($0.name)»: \(title) (:2408)…") }
                        ?? String(localized: "Проверяю подключение: \(title) (:2408)…")
                    let altOutcome = await WarpCheck.run(alt, through: server, settings: settings, wanted: { run == mine })
                    guard run == mine else { return nil }
                    if case .connected = altOutcome { return alt }
                    if altOutcome == .busy { busy = true }
                }
            }
            // The plain WireGuard one is what an address search starts from.
            if first == nil { first = profile }
        }
        if first == nil {
            problem = identities.isEmpty
                ? server.map { String(localized: "Через сервер «\($0.name)» не удалось зарегистрировать WARP: сервер не работает или закрывает Cloudflare. Выберите другой сервер.") }
                ?? String(localized: "Cloudflare не зарегистрировал WARP напрямую: его сервер не ответил или отказал. Если Cloudflare закрыт в вашей сети, выберите рабочий сервер в поле «Подключать» или включите «Фрагментация TLS» в дополнительных настройках.")
                : String(localized: "Не удалось собрать настройки WARP. Повторите ещё раз.")
        } else if let server {
            problem = busy ? Self.busyText(server)
                : handshakeOnly ? String(localized: "WARP открылся через сервер «\(server.name)» не полностью или не перешёл на прямое подключение. Так бывает, если ваша сеть закрывает Cloudflare по UDP или сервер выходит на другой узел Cloudflare. Выберите другой сервер или снимите галку «Сменить регион через сервер».")
                : String(localized: "Через сервер «\(server.name)» WARP не подключается: сервер не работает, не пропускает UDP или закрывает Cloudflare. Выберите другой сервер или другой вид WARP.")
        } else {
            draft = first
            problem = String(localized: "Напрямую WARP не подключается: в вашей сети этот адрес Cloudflare не отвечает. Найдите рабочий адрес или подключайте WARP через свой сервер.")
        }
        return nil
    }

    private static func withHandshakeRegion(_ json: String, _ region: String, keepHandshakeOnly: Bool) -> String? {
        guard var item = ProfileFormFields.object(json),
              var outbound = item["outbound"] as? [String: Any]
        else { return nil }
        outbound["handshake_region"] = region
        if keepHandshakeOnly {
            outbound["detour_handshake_only"] = true
        } else {
            outbound.removeValue(forKey: "detour_handshake_only")
        }
        item["outbound"] = outbound
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func withMasqueSni(_ json: String, _ sni: String, force: Bool = false) -> String? {
        guard var item = ProfileFormFields.object(json),
              var outbound = item["outbound"] as? [String: Any]
        else { return nil }
        var tls = (outbound["tls"] as? [String: Any]) ?? ["enabled": true]
        let current = (tls["server_name"] as? String) ?? ""
        if !force { guard current.isEmpty else { return nil } }
        tls["enabled"] = true
        tls["server_name"] = sni
        outbound["tls"] = tls
        item["outbound"] = outbound
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func withMasqueHttp2(_ json: String, port: Int = 443) -> String? {
        guard var item = ProfileFormFields.object(json),
              var outbound = item["outbound"] as? [String: Any]
        else { return nil }
        outbound["http_version"] = 2
        outbound["server_port"] = port
        item["outbound"] = outbound
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func withMasqueHttp3(_ json: String) -> String? {
        guard var item = ProfileFormFields.object(json),
              var outbound = item["outbound"] as? [String: Any]
        else { return nil }
        outbound["http_version"] = 3
        outbound["disable_version_fallback"] = true
        item["outbound"] = outbound
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func withMasquePort(_ json: String, _ port: Int) -> String? {
        guard var item = ProfileFormFields.object(json),
              var outbound = item["outbound"] as? [String: Any],
              (outbound["server_port"] as? Int) != port
        else { return nil }
        outbound["server_port"] = port
        item["outbound"] = outbound
        guard let data = try? JSONSerialization.data(withJSONObject: item) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func busyText(_ server: StoredProfile) -> String {
        String(localized: "Сервер «\(server.name)» сейчас занят туннелем, проверить WARP через него нельзя. Отключите VPN или выберите другой сервер.")
    }

    func failed(_ error: Error) { problem = error.localizedDescription }

    func cancel() {
        guard running else { return }
        run += 1
        (running, status) = (false, nil)
        // Only this check: a ping or a speed test on another screen goes on.
        RliosStopWarpTest()
    }
}

/// How Cloudflare's registration is reached where it is blocked (rlios.WarpRegistration).
enum WarpRegistration {
    static let defaults = "api.cloudflareclient.com\napi.devices.cloudflare.com"

    static func json() -> String {
        let store = UserDefaults.standard
        let hosts = (store.string(forKey: "warp-hosts") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        // The built-in list saved word for word would miss later changes to it.
        let fields: [String: Any] = ["hosts": hosts == defaults ? "" : hosts, "fragment": store.bool(forKey: "warp-fragment"),
                                     "record_fragment": store.bool(forKey: "warp-record-fragment"),
                                     "fallback_delay": store.string(forKey: "warp-fragment-delay") ?? ""]
        return (try? JSONSerialization.data(withJSONObject: fields)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
    }
}

/// Cloudflare WARP, laid out as in Rawline and RawlineMobile: everything through WARP, my WARPs, and what helps when
/// Cloudflare does not answer.
struct WarpView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @AppStorage("warp-fragment") private var fragment = false
    @AppStorage("warp-record-fragment") private var recordFragment = false
    @AppStorage("warp-fragment-delay") private var delay = ""
    @State private var adding = false
    @State private var actions: StoredProfile?
    @State private var editing: EditorTarget?
    @State private var finding: StoredProfile?
    @State private var removing: StoredProfile?
    @State private var results: [UUID: String] = [:]
    @State private var checking: UUID?
    @State private var selectedIDs: Set<UUID> = []
    @State private var tool: HomeTool?
    @AppStorage("pinnedProfiles") private var pinnedRaw = ""
    private var pinned: Set<String> { Set(pinnedRaw.split(separator: ",").map(String.init)) }

    private var warps: [StoredProfile] { store.db.profiles.filter(WarpProfiles.isWarp) }
    private var chosen: StoredProfile? { GlobalWarp.profile(store.settings.warpProfile, in: store.db.profiles) }
    /// The WARP in the connection, as it is saved: any change of it restarts a running tunnel.
    private var effective: String? { store.settings.warpAll ? chosen?.json : nil }

    /// A chain's first hop: an ordinary server, not a chain, an auto selector or another WARP.
    static func servers(_ store: ProfileStore) -> [StoredProfile] {
        store.db.profiles.filter { $0.supported && !$0.isGroup && $0.type != "fullconfig" && !WarpProfiles.isWarp($0) }
    }

    static func currentServer(_ store: ProfileStore) -> StoredProfile? {
        store.selected.flatMap { selected in servers(store).first { $0.id == selected.id } }
    }

    var body: some View {
        let list = warps
        Form {
            Section {
                Toggle("Пускать весь трафик через WARP", isOn: Binding(get: { store.settings.warpAll }, set: turn))
                Text(path).font(.footnote).foregroundStyle(.secondary)
                if !list.isEmpty {
                    ChoiceRow("Какой WARP использовать", selection: $store.settings.warpProfile,
                              options: list.map { (Text(verbatim: $0.name + " · " + WarpProfiles.modeName($0)), Optional($0.id)) }, fallback: Text("Не выбран"))
                }
            } header: { Text("Весь трафик через WARP") } footer: {
                Text("Сайты увидят адрес Cloudflare вместо адреса вашего сервера. Отдельные сайты можно пустить мимо: в правилах маршрутизации выберите «В обход WARP».")
            }.mobileRow()
            Section {
                Button { adding = true } label: { Label("Добавить WARP", systemImage: "plus") }
                if let target = chosen ?? list.first {
                    Button { finding = target } label: { Label("Найти рабочий адрес WARP", systemImage: "magnifyingglass") }
                }
                if list.isEmpty {
                    Text("Пока ни одного. Нажмите «Добавить WARP»: Rawline зарегистрирует его в Cloudflare, проверит подключение и только после этого добавит.")
                        .font(.footnote).foregroundStyle(.secondary)
                } else {
                    HStack(spacing: 10) {
                        WarpMark(size: 16)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: "Все профили WARP (\(list.count))").font(.subheadline.weight(.semibold))
                            Text("Виртуальная группа для общих проверок").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Button { store.test(list) } label: {
                            Image(systemName: "gauge.with.dots.needle.67percent").font(.system(size: 16))
                                .frame(width: 34, height: 34)
                                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.secondary.opacity(0.35)))
                        }.buttonStyle(.borderless)
                        Menu {
                            if store.testing {
                                Button(role: .destructive) { store.stopTests() } label: { Label("Остановить тестирование", systemImage: "stop.circle") }
                                Divider()
                            }
                            Button { selectedIDs = Set(list.map(\.id)) } label: { Label("Выбрать все", systemImage: "checkmark.circle") }
                            if !selectedIDs.isEmpty {
                                Button { selectedIDs.removeAll() } label: { Label("Снять выделение", systemImage: "xmark.circle") }
                            }
                            Divider()
                            Button { store.test(list) } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.33percent") }
                            Button { store.speedTest(list) } label: { Label("Тест скорости", systemImage: "speedometer") }
                            Button { store.ipTest(list) } label: { Label("Определить выходной IP выбранных", systemImage: "globe") }
                            Button { store.serviceTest(list) } label: { Label("Проверка сервисов", systemImage: "checkmark.shield") }
                            Button { tool = .compound(list) } label: { Label("Комплексный тест", systemImage: "square.3.layers.3d") }
                            if let target = chosen ?? list.first {
                                Button { finding = target } label: { Label("Найти рабочий адрес", systemImage: "magnifyingglass") }
                            }
                        } label: {
                            Image(systemName: "ellipsis").font(.system(size: 16))
                                .frame(width: 34, height: 34)
                                .background(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.secondary.opacity(0.35)))
                        }
                    }
                    .padding(.vertical, 2)
                }
                ForEach(list) { profile in
                    let isSel = selectedIDs.contains(profile.id)
                    row(profile)
                        .contentShape(Rectangle())
                        .background(isSel ? Color.gray.opacity(0.28) : Color.clear, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .overlay {
                            if isSel {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color.gray.opacity(0.65), lineWidth: 1.2)
                                    .allowsHitTesting(false)
                            }
                        }
                        .onTapGesture {
                            if !selectedIDs.isEmpty {
                                if isSel { selectedIDs.remove(profile.id) } else { selectedIDs.insert(profile.id) }
                            } else {
                                editing = EditorTarget(profile: profile)
                            }
                        }
                        .onLongPressGesture(minimumDuration: 0.4) { actions = profile }
                        .swipeActions(edge: .leading, allowsFullSwipe: false) {
                            Button { check(profile) } label: { Label("Пинг тест", systemImage: "gauge.with.dots.needle.67percent") }.tint(.green)
                            if let link = profile.shareLink {
                                Button { UIPasteboard.general.string = link; store.message = String(localized: "Ссылка скопирована") } label: {
                                    Label("Поделиться", systemImage: "arrowshape.turn.up.right")
                                }.tint(.blue)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Удалить", role: .destructive) { removing = profile }
                            Button {
                                var set = pinned
                                if set.contains(profile.id.uuidString) { set.remove(profile.id.uuidString) } else { set.insert(profile.id.uuidString) }
                                pinnedRaw = set.sorted().joined(separator: ",")
                            } label: { Label(pinned.contains(profile.id.uuidString) ? "Открепить" : "Закрепить", systemImage: "pin") }.tint(.orange)
                        }
                }
            } header: { Text("Мои WARP") } footer: {
                Text("Это обычные профили: к WARP можно подключиться и отдельно, поставить его в цепочку после сервера или выбрать в правиле маршрутизации.")
            }.mobileRow()
            Section {
                NavigationLink { WarpHostsView() } label: { Text("Домены регистрации") }
                Toggle("Фрагментация TLS", isOn: $fragment)
                Toggle("Фрагментация записей TLS", isOn: $recordFragment)
                if fragment {
                    LabeledContent("Задержка") {
                        TextField("500ms", text: $delay).multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                }
            } header: { Text("Дополнительно") } footer: {
                Text("Нужно, только если Cloudflare не отвечает при добавлении WARP.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Cloudflare WARP")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: store.settings) { _ in store.saveSettings() }
        .onChange(of: effective) { _ in vpn.reload(store) }
        .onChange(of: list.map(\.id)) { ids in selectedIDs.formIntersection(ids) }
        .safeAreaInset(edge: .bottom) {
            if !selectedIDs.isEmpty {
                HStack(spacing: 12) {
                    Text("Выбрано: \(selectedIDs.count)").font(.subheadline.weight(.semibold))
                    Spacer()
                    Button("Снять") { selectedIDs.removeAll() }.font(.subheadline)
                }
                .padding(.horizontal, 16).padding(.vertical, 10)
                .background(.ultraThinMaterial, in: Capsule())
                .padding(.horizontal, 16).padding(.bottom, 8)
            }
        }
        .modifier(HomeToolSheet(tool: $tool))
        .sheet(isPresented: $adding) { WarpAddView(server: WarpView.currentServer(store)?.id).environmentObject(store).mobileThemed() }
        .background {
            // Each window on a view of its own: several on one view would leave only the last.
            Color.clear.sheet(item: $actions) { profile in
                let targets = (selectedIDs.contains(profile.id) && selectedIDs.count > 1) ? list.filter { selectedIDs.contains($0.id) } : [profile]
                let targetIDs = Set(targets.map(\.id))
                let multi = targets.count > 1
                let allPinned = targets.allSatisfy { pinned.contains($0.id.uuidString) }
                FittedSheet {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(multi ? "Выбрано: \(targets.count)" : profile.name)
                                .font(.geologica(18, .bold)).lineLimit(2)
                                .padding(.horizontal, 6).padding(.top, 22).padding(.bottom, 4)
                            Button {
                                var set = pinned
                                for t in targets { if allPinned { set.remove(t.id.uuidString) } else { set.insert(t.id.uuidString) } }
                                pinnedRaw = set.sorted().joined(separator: ",")
                                actions = nil
                            } label: { Label(allPinned ? "Открепить" : "Закрепить", systemImage: allPinned ? "pin.slash" : "pin") }
                            Divider()
                            if !multi {
                                let runningThis = vpn.isActive && store.selected?.id == profile.id
                                Button {
                                    actions = nil
                                    if runningThis { vpn.disconnect() }
                                    else {
                                        store.select(profile)
                                        if vpn.isActive { vpn.reload(store) }
                                        else { Task { await vpn.connect(profile: profile, settings: store.settings) } }
                                    }
                                } label: { Label(runningThis ? "Остановить" : "Запустить", systemImage: runningThis ? "stop.fill" : "play.fill") }
                                if let link = profile.shareLink {
                                    Button {
                                        UIPasteboard.general.string = link
                                        store.message = String(localized: "Ссылка скопирована")
                                        actions = nil
                                    } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
                                }
                                Button { actions = nil; editing = EditorTarget(profile: profile) } label: { Label("Изменить", systemImage: "pencil") }
                            }
                            Button(role: .destructive) {
                                actions = nil
                                if multi {
                                    selectedIDs.removeAll()
                                    _ = store.remove(targetIDs)
                                } else {
                                    removing = profile
                                }
                            } label: { Label("Удалить", systemImage: "trash") }
                            Divider()
                            Button { selectedIDs = Set(list.map(\.id)); actions = nil } label: { Label("Выбрать все", systemImage: "checkmark.circle") }
                            if !selectedIDs.isEmpty {
                                Button { selectedIDs.removeAll(); actions = nil } label: { Label("Снять выделение", systemImage: "xmark.circle") }
                            }
                            Button { store.duplicate(targets); selectedIDs.removeAll(); actions = nil } label: { Label("Дублировать", systemImage: "plus.square.on.square") }
                            if !store.db.subscriptions.isEmpty {
                                Menu {
                                    if targets.contains(where: { $0.group != nil }) {
                                        Button("Список серверов") { store.move(targets, to: ""); selectedIDs.removeAll(); actions = nil }
                                    }
                                    ForEach(store.db.subscriptions.filter { sub in targets.contains { $0.group != sub.id.uuidString } }) { sub in
                                        Button { store.move(targets, to: sub.id.uuidString); selectedIDs.removeAll(); actions = nil } label: { Text(verbatim: sub.name) }
                                    }
                                } label: { Label(multi ? "Переместить (\(targets.count)) в группу" : "Переместить в группу", systemImage: "folder") }
                            }
                            Divider()
                            if store.testing || !store.pinging.isEmpty {
                                Button(role: .destructive) { actions = nil; store.stopTests() } label: { Label("Остановить тестирование", systemImage: "stop.circle") }
                                Divider()
                            }
                            Button { actions = nil; if multi { store.test(targets) } else { check(profile) } } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.67percent") }
                            Button { actions = nil; store.speedTest(targets) } label: { Label("Тест скорости", systemImage: "speedometer") }
                            Button { actions = nil; store.ipTest(targets) } label: { Label(multi ? "Определить выходной IP выбранных" : "Определить выходной IP", systemImage: "globe") }
                            Button { actions = nil; store.serviceTest(targets) } label: { Label("Проверка сервисов", systemImage: "checkmark.shield") }
                            Button { actions = nil; tool = .compound(targets) } label: { Label("Комплексный тест", systemImage: "square.3.layers.3d") }
                            if !multi {
                                Button { actions = nil; finding = profile } label: { Label("Найти рабочий адрес", systemImage: "magnifyingglass") }
                            }
                            Button {
                                store.clearLatency(for: targetIDs)
                                for id in targetIDs { results.removeValue(forKey: id) }
                                actions = nil
                            } label: { Label("Очистить результат теста", systemImage: "eraser") }
                        }
                        .buttonStyle(SheetRowStyle())
                        .menuStyle(.button)
                        .padding(.horizontal, 14).padding(.bottom, 16)
                    }
                    .frame(maxHeight: UIScreen.main.bounds.height * 0.72)
                }
                .mobileThemed()
            }
            Color.clear.sheet(item: $finding, onDismiss: { results = [:] }) { WarpFinderView(profile: $0).environmentObject(store).mobileThemed() }
            Color.clear.sheet(item: $editing, onDismiss: { results = [:] }) { target in
                ProfileEditorView(original: target.profile).environmentObject(store).mobileThemed()
            }
        }
        .alert("Удалить WARP?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { profile in
            Button("Удалить", role: .destructive) { store.delete(at: IndexSet(integer: 0), in: [profile]) }
            Button("Отмена", role: .cancel) {}
        } message: { profile in
            if store.settings.warpAll, store.settings.warpProfile == profile.id {
                Text("Через этот WARP сейчас идёт весь трафик. Удалить его и выключить WARP?")
            } else {
                Text("Удалить этот WARP? Цепочки и правила, где он используется, перестанут работать.")
            }
        }
    }

    private func row(_ profile: StoredProfile) -> some View {
        HStack(spacing: 12) {
            WarpMark(size: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: profile.name)
                Text(verbatim: details(profile)).font(.caption).foregroundStyle(.secondary)
                if let result = results[profile.id] { Text(verbatim: result).font(.caption).foregroundStyle(.secondary) }
                let services = store.serviceMarks(profile.id)
                if !services.isEmpty { ServiceStrip(marks: services).padding(.top, 2) }
            }
            Spacer(minLength: 8)
            if checking == profile.id || store.pinging.contains(profile.id) {
                ProgressView()
            } else if store.measuring.contains(profile.id) {
                SpeedGauge()
            } else if let info = store.exitInfo[profile.id], !info.isEmpty {
                Text(verbatim: info).font(.caption).foregroundStyle(info.hasPrefix("✕") ? .red : .green).lineLimit(1)
            } else if let ms = store.latency[profile.id] {
                if ms > 0 { Text("\(ms) ms").font(.caption).foregroundStyle(ServerRow.color(ms)) }
                else { Text("недоступен").font(.caption).foregroundStyle(.secondary) }
            }
            Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
    }

    private var path: String {
        let server = store.selected.map { "«\($0.name)»" } ?? String(localized: "сервер")
        guard store.settings.warpAll else { return String(localized: "Сейчас: вы → \(server) → сайт. WARP не участвует.") }
        guard let chosen else { return String(localized: "Включено, но WARP не выбран: подключение не запустится. Выберите WARP ниже или добавьте новый.") }
        // A WARP itself is not put behind another, so the server only matters to one that has it before itself.
        if WarpProfiles.opensThroughServer(chosen), store.selected.map({ !WarpProfiles.usesWarp($0) }) ?? true {
            if let region = WarpProfiles.handshakeRegion(chosen) {
                return String(localized: "Сейчас: вы → WARP «\(chosen.name)» → сайт. Регион даёт Psiphon (\(region)), трафик через него не идёт.")
            }
            return String(localized: "Сейчас: вы → WARP «\(chosen.name)» → сайт. Регион даёт \(server), трафик через него не идёт.")
        }
        return String(localized: "Сейчас: вы → \(server) → WARP «\(chosen.name)» → сайт")
    }

    private func turn(_ on: Bool) {
        if on, chosen == nil {
            guard let first = warps.first(where: \.supported) else { adding = true; return }
            store.settings.warpProfile = first.id
        }
        store.settings.warpAll = on
    }

    private func check(_ profile: StoredProfile) {
        guard checking == nil else { return }
        checking = profile.id
        results[profile.id] = String(localized: "Проверяю…")
        let settings = store.settings, server = Self.currentServer(store)
        Task {
            var text = String(localized: "напрямую: \(WarpCheck.text(await WarpCheck.run(profile.json, through: nil, settings: settings)))")
            if let server {
                let behind = WarpCheck.text(await WarpCheck.run(profile.json, through: server, settings: settings))
                text += " · " + String(localized: "через «\(server.name)»: \(behind)")
            }
            results[profile.id] = text
            checking = nil
        }
    }

    private func details(_ profile: StoredProfile) -> String {
        let place = store.db.subscriptions.first { $0.id.uuidString == profile.group }?.name ?? String(localized: "Список серверов")
        return [WarpProfiles.modeName(profile), place, WarpProfiles.address(profile)].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

/// «Добавить WARP»: the kind, the way it connects, its name and group; nothing is saved until a page opened through it.
struct WarpAddView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @StateObject private var maker = WarpMaker()
    @AppStorage("warp-terms") private var accepted = false
    @State private var kind = "auto"
    @State private var server: UUID?
    @State private var routeMode: String
    @State private var useServerPsiphon = false
    @State private var psiphonRegion = "DE"
    @State private var chained = false
    @State private var handshakeOnly = false
    @State private var masqueSni = ""
    @State private var masquePort = ""
    @State private var masqueHttp = 0
    @State private var name = ""
    @State private var group = ""
    @State private var asking = false
    @State private var finding: StoredProfile?

    private static let routeModes: [(code: String, label: String)] = [
        ("direct", "User → WARP"),
        ("direct_psiphon", "User → Psiphon → WARP"),
        ("server", "User → Server → WARP"),
    ]

    private static let psiphonRegions: [(code: String, label: String)] = [
        ("DE", "🇩🇪 Германия (DE)"), ("NL", "🇳🇱 Нидерланды (NL)"), ("US", "🇺🇸 США (US)"),
        ("GB", "🇬🇧 Великобритания (GB)"), ("FR", "🇫🇷 Франция (FR)"), ("FI", "🇫🇮 Финляндия (FI)"),
        ("SE", "🇸🇪 Швеция (SE)"), ("CH", "🇨🇭 Швейцария (CH)"), ("PL", "🇵🇱 Польша (PL)"),
        ("AT", "🇦🇹 Австрия (AT)"), ("CA", "🇨🇦 Канада (CA)"), ("JP", "🇯🇵 Япония (JP)"),
        ("SG", "🇸🇬 Сингапур (SG)"), ("CZ", "🇨🇿 Чехия (CZ)"), ("ES", "🇪🇸 Испания (ES)"),
        ("IT", "🇮🇹 Италия (IT)"), ("NO", "🇳🇴 Норвегия (NO)"), ("RO", "🇷🇴 Румыния (RO)"),
        ("EE", "🇪🇪 Эстония (EE)"), ("LV", "🇱🇻 Латвия (LV)"), ("LT", "🇱🇹 Литва (LT)"),
        ("BG", "🇧🇬 Болгария (BG)"), ("IE", "🇮🇪 Ирландия (IE)"), ("AU", "🇦🇺 Австралия (AU)"),
    ]

    init(server: UUID?) {
        _server = State(initialValue: server)
        _routeMode = State(initialValue: server != nil ? "server" : "direct")
    }

    private var title: String {
        let typed = name.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? WarpProfiles.nextName(store.db.profiles.filter(WarpProfiles.isWarp).map(\.name)) : typed
    }

    private var allowPsiphon: Bool { kind == "auto" || kind == "masque" }
    private var usesServer: Bool { routeMode == "server" }
    private var usesPsiphon: Bool { routeMode == "direct_psiphon" || (usesServer && useServerPsiphon && allowPsiphon) }
    private var through: StoredProfile? { usesServer ? WarpView.servers(store).first { $0.id == server } : nil }
    /// The server (and optional Psiphon) only opens the tunnel and gives it its region.
    private var direct: Bool { usesServer && handshakeOnly && (kind == "masque" || usesPsiphon) && through != nil }

    private var regionNote: LocalizedStringKey {
        let savedNote = (usesServer && !chained && !direct)
            ? "\nСохранится 1 профиль WARP (для цепочки или «Весь трафик через WARP»)."
            : ""
        if routeMode == "direct_psiphon" {
            return "Рукопожатие: вы → Psiphon (\(psiphonRegion)) → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион \(psiphonRegion), напрямую на вашей скорости)"
        }
        if usesServer && usesPsiphon && direct {
            return "Рукопожатие: вы → сервер → Psiphon (\(psiphonRegion)) → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион \(psiphonRegion), напрямую на вашей скорости)"
        }
        if usesServer && usesPsiphon {
            return "Рукопожатие и трафик: вы → сервер → Psiphon (\(psiphonRegion)) → Cloudflare WARP\nМедленнее, но скрывает ваш IP даже от Cloudflare\(savedNote)"
        }
        if !usesServer {
            return (kind == "auto" || kind == "masque")
                ? "Рукопожатие и трафик: вы → Cloudflare WARP\nРегион останется вашим. Для смены страны выберите режим с Psiphon или сервером."
                : "Рукопожатие и трафик: вы → Cloudflare WARP\nРегион останется вашим. Режимы с Psiphon доступны только для MASQUE."
        }
        if direct {
            return "Рукопожатие: вы → сервер → Cloudflare WARP\nТрафик: вы → Cloudflare WARP (регион как у сервера, напрямую)."
        }
        if kind == "masque" {
            return "Рукопожатие и трафик: вы → сервер → Cloudflare WARP\nРегион как у сервера, весь трафик идёт через него.\(savedNote)"
        }
        return "Рукопожатие и трафик: вы → сервер → Cloudflare WARP\nРегион как у сервера. Режим «трафик напрямую» доступен только в MASQUE.\(savedNote)"
    }

    var body: some View {
        let servers = WarpView.servers(store)
        let through = through, direct = direct
        NavigationStack {
            Form {
                Group {
                    Section {
                        ForEach(WarpMaker.kinds, id: \.id) { item in
                            Button { kind = item.id } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        if item.id == "auto" { Text("Подобрать автоматически") } else { Text(verbatim: item.title) }
                                        Text(item.about).font(.footnote).foregroundStyle(.secondary)
                                    }
                                    Spacer(minLength: 8)
                                    ChoiceMark(kind == item.id)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(kind == item.id ? .isSelected : [])
                        }
                    } header: { Text("Вид") }.mobileRow()
                    Section {
                        let allowPsiphon = kind == "auto" || kind == "masque"
                        let availableRoutes = Self.routeModes.filter { allowPsiphon || ($0.code == "direct" || $0.code == "server") }
                        ChoiceRow("Режим", selection: $routeMode, options: availableRoutes.map { (Text(verbatim: $0.label), $0.code) })
                        if usesServer {
                            NavigationLink { WarpServerPicker(servers: servers, choice: $server) } label: {
                                LabeledContent("Сервер", value: through?.name ?? String(localized: "Выберите сервер…"))
                            }
                            if allowPsiphon {
                                Toggle("Использовать Psiphon для смены страны", isOn: $useServerPsiphon)
                            }
                        }
                        if usesPsiphon {
                            ChoiceRow("Страна Psiphon", selection: $psiphonRegion,
                                      options: Self.psiphonRegions.map { (Text(verbatim: $0.label), $0.code) })
                        }
                        if usesServer {
                            if kind == "masque" || usesPsiphon { Toggle("Только смена региона (трафик напрямую)", isOn: $handshakeOnly) }
                            Toggle("Также создать готовую цепочку «Сервер → WARP»", isOn: Binding(get: { chained || direct }, set: { chained = $0 })).disabled(direct)
                        }
                        Text(regionNote).font(.footnote).foregroundStyle(.secondary)
                        if usesPsiphon || kind == "masque" {
                            let requiresH3 = usesPsiphon || direct
                            LabeledContent("SNI MASQUE") {
                                TextField("Пусто – без SNI", text: $masqueSni)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .multilineTextAlignment(.trailing)
                            }
                            LabeledContent("Порт MASQUE") {
                                TextField("443", text: $masquePort)
                                    .keyboardType(.numberPad)
                                    .multilineTextAlignment(.trailing)
                            }
                            ChoiceRow("Версия HTTP", selection: $masqueHttp,
                                      options: [(Text("Авто (HTTP/3 → HTTP/2)"), 0), (Text(verbatim: "HTTP/3 (UDP)"), 3)] +
                                          (requiresH3 ? [] : [(Text(verbatim: "HTTP/2 (TCP)"), 2)]))
                        }
                        LabeledContent("Название") {
                            TextField(WarpProfiles.nextName(store.db.profiles.filter(WarpProfiles.isWarp).map(\.name)), text: $name)
                                .multilineTextAlignment(.trailing)
                        }
                        ChoiceRow("Группа", selection: $group,
                                  options: [(Text("Список серверов"), "")] + store.db.subscriptions.map { (Text(verbatim: $0.name), $0.id.uuidString) })
                    } footer: {
                        Text("Можно выбрать и подписку: при её обновлении WARP останется в группе.")
                    }.mobileRow()
                }
                .disabled(maker.running)
                Section {
                    Button {
                        if accepted { start() } else { asking = true }
                    } label: {
                        HStack {
                            Text("Проверить и добавить")
                            Spacer()
                            if maker.running { ProgressView() }
                        }
                    }
                    .disabled(maker.running)
                    if let status = maker.status { Text(verbatim: status).font(.footnote).foregroundStyle(.secondary) }
                    if let problem = maker.problem {
                        Text("WARP не добавлен. \(problem)").font(.footnote).foregroundStyle(.red)
                    }
                    if let draft = maker.draft, !maker.running {
                        Button("Найти рабочий адрес") { finding = StoredProfile.fromParserOutput("[" + draft + "]", group: nil).first }
                    }
                } footer: {
                    Text("Rawline зарегистрирует WARP в Cloudflare и откроет через него страницу. Если подключиться не получится, ничего не добавится.")
                }.mobileRow()
            }
            .mobileForm()
            .navigationTitle("Добавить WARP")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } } }
            .alert("Cloudflare WARP", isPresented: $asking) {
                Button("Принимаю") { accepted = true; start() }
                Button("Открыть условия") { openURL(URL(string: "https://www.cloudflare.com/application/terms/")!) }
                Button("Отмена", role: .cancel) {}
            } message: {
                Text("Rawline зарегистрирует в Cloudflare новое устройство WARP. Вы принимаете условия использования Cloudflare WARP?")
            }
            .sheet(item: $finding) { draft in
                // Only addresses that already opened a page are offered: the chosen one needs no second check.
                WarpFinderView(profile: draft) { save($0) }.environmentObject(store).mobileThemed()
            }
        }
        .onChange(of: routeMode) { newMode in
            if newMode == "direct_psiphon" && kind == "auto" { kind = "masque" }
            if newMode == "direct_psiphon" && masqueHttp == 2 { masqueHttp = 0 }
        }
        .onChange(of: useServerPsiphon) { on in
            if on && kind == "auto" { kind = "masque" }
            if on && masqueHttp == 2 { masqueHttp = 0 }
        }
        .onChange(of: kind) { newKind in
            if newKind != "auto" && newKind != "masque" {
                if routeMode == "direct_psiphon" { routeMode = "direct" }
                useServerPsiphon = false
            }
        }
        .interactiveDismissDisabled(maker.running)
        .onDisappear { maker.cancel() }
    }

    private func start() {
        if usesServer && through == nil {
            maker.failed(NSError(domain: "Rawline", code: 1, userInfo: [NSLocalizedDescriptionKey: "Выберите сервер или переключите режим на «User → WARP»."]))
            return
        }
        let through = through, direct = direct
        let region = usesPsiphon ? psiphonRegion : ""
        let chosenKind = usesPsiphon ? "masque" : kind
        let parsedPort = Int(masquePort.trimmingCharacters(in: .whitespaces)) ?? 0
        let requiresH3 = !region.isEmpty || direct
        let chosenHttp = (requiresH3 && masqueHttp == 2) ? 0 : masqueHttp
        Task {
            guard let made = await maker.make(chosenKind, through: through, handshakeOnly: direct, handshakeRegion: region,
                                              masqueSni: chosenKind == "masque" ? masqueSni : "",
                                              masquePort: chosenKind == "masque" ? parsedPort : 0,
                                              masqueHttpVersion: chosenKind == "masque" ? chosenHttp : 0,
                                              settings: store.settings, registration: WarpRegistration.json()) else { return }
            save(made)
        }
    }

    private func save(_ json: String) {
        do {
            _ = try store.keepWarp(json, name: title, group: group, chainAfter: usesServer && (chained || direct) ? server : nil)
            dismiss()
        } catch { maker.failed(error) }
    }
}

/// «Домены регистрации»: one per line, tried in order.
private struct WarpHostsView: View {
    @AppStorage("warp-hosts") private var hosts = ""

    var body: some View {
        Form {
            Section {
                TextField(WarpRegistration.defaults, text: $hosts, axis: .vertical).lineLimit(3...10)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            } footer: {
                Text("По одному домену в строке. Rawline пробует их по порядку и берёт первый, который принял регистрацию. Пусто: \(WarpRegistration.defaults.replacingOccurrences(of: "\n", with: ", ")).")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Домены регистрации")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct WarpServerPicker: View {
    @Environment(\.dismiss) private var dismiss
    let servers: [StoredProfile]
    @Binding var choice: UUID?
    @State private var search = ""

    var body: some View {
        Form {
            Section {
                ForEach(servers.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) }) { profile in
                    Button { choice = profile.id; dismiss() } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: profile.name)
                                Text(verbatim: ProtocolLabel.of(profile)).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            ChoiceMark(choice == profile.id)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }.mobileRow()
        }
        .mobileForm()
        .searchable(text: $search, prompt: "Сервер")
        .navigationTitle("Сервер")
        .navigationBarTitleDisplayMode(.inline)
    }
}
