import Foundation
import NetworkExtension
import RawlineCore
import WidgetKit

/// Owns the NETunnelProviderManager of the packet tunnel extension.
@MainActor
final class VPNController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?
    /// The profile the tunnel runs while it is up: tests in the app leave its remote session alone.
    @MainActor static var tunnelProfileJSON: String?
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    /// A start asked for here that has neither come up nor failed yet, and whether iOS has taken it: a
    /// "disconnected" seen before that belongs to the tunnel that ran earlier.
    private var launching = false
    private var launched = false
    /// The server the running tunnel was started with, for an app opened again while it runs.
    private static let runningKey = "running-profile"

    init() {
        Task { await load() }
    }

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first
            observe()
            status = manager?.connection.status ?? .invalid
            if isActive, Self.tunnelProfileJSON == nil, let id = UserDefaults.standard.string(forKey: Self.runningKey) {
                Self.tunnelProfileJSON = ProfileStore.shared.db.profiles.first { $0.id.uuidString == id }?.json
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func observe() {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        guard let connection = manager?.connection else { return }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: connection, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.statusChanged(connection)
                WidgetCenter.shared.reloadAllTimelines()
            }
        }
    }

    private func statusChanged(_ connection: NEVPNConnection) {
        status = connection.status
        switch status {
        case .connected:
            launching = false
        case .disconnected, .invalid:
            guard !launching || launched else { return }
            // Down for whatever reason (the start failed, iOS or the user in Settings stopped it): no server's
            // session is held any more, and a reason, if there is one, goes on the home screen.
            let byApp = Self.tunnelProfileJSON == nil
            launching = false
            Self.tunnelProfileJSON = nil
            guard !byApp else { return }
            if let text = try? String(contentsOf: AppGroup.startErrorFile, encoding: .utf8), !text.isEmpty {
                try? FileManager.default.removeItem(at: AppGroup.startErrorFile)
                lastError = text
                return
            }
            let mine = switchGeneration
            connection.fetchLastDisconnectError { [weak self] error in
                guard let text = error?.localizedDescription else { return }
                Task { @MainActor in
                    guard let self, self.switchGeneration == mine, !self.isActive, self.lastError == nil else { return }
                    self.lastError = text
                }
            }
        default:
            break
        }
    }

    private func prepareManager() async throws -> NETunnelProviderManager {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroup.tunnelBundleIdentifier
        proto.serverAddress = "Rawline"
        proto.disconnectOnSleep = false
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Rawline"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        observe()
        return manager
    }

    /// Builds and checks the config in the app (where memory is not tight), then starts the extension.
    func connect(profile: StoredProfile, settings: VPNSettings) async {
        // A disconnect, a server switch or another connect while this one waits (token refresh, the core's
        // build, the preferences) supersedes it: it neither writes the config nor starts the tunnel.
        switchGeneration += 1
        let mine = switchGeneration
        Self.tunnelProfileJSON = profile.json
        launching = true
        launched = false
        lastError = nil
        try? FileManager.default.removeItem(at: AppGroup.startErrorFile)
        do {
            var settings = settings
            if settings.dashboard, let path = Dashboard.install() { settings.dashboardPath = path }
            var settingsJSON = settings.json
            var profileJSON = profile.json
            if VKAccountChoice.teams(for: profile) {
                profileJSON = try Self.settingAccount(profileJSON, "teams")
            }
            // A lab account chosen in the profile menu: the transport takes TURN from that account's calls
            // (RawlineMobile's AccountLab.turnAccount; WDTT Plus through the loopback helper).
            if let n = VKAccountChoice.slot(for: profile), n > 0 {
                profileJSON = try Self.settingAccount(profileJSON, "vk")
            }
            settingsJSON = Self.routedSettings(settingsJSON, profile: profile)
            // A profile on the bound VK account gets a fresh calls token for this launch only.
            if Self.usesAccount(profileJSON, "vk"),
               var dict = (try? JSONSerialization.jsonObject(with: Data(settingsJSON.utf8))) as? [String: Any] {
                dict["vk_account"] = try await VKAccountChoice.account(for: profile)
                settingsJSON = String(decoding: try JSONSerialization.data(withJSONObject: dict), as: UTF8.self)
            }
            // A profile on the bound MAX account (MRTT) gets its binding.
            if Self.usesAccount(profileJSON, "max"),
               var dict = (try? JSONSerialization.jsonObject(with: Data(settingsJSON.utf8))) as? [String: Any] {
                dict["max_account"] = try MAXAccountStore.shared.settingsValue(slot: MAXAccountChoice.slot(for: profile))
                settingsJSON = String(decoding: try JSONSerialization.data(withJSONObject: dict), as: UTF8.self)
            }
            // Building and checking the config is the core's work (tens of milliseconds, more for Xray): off the
            // main thread, so the connect button keeps its frames while it runs.
            let (profileText, settingsText) = (profileJSON, settingsJSON)
            guard mine == switchGeneration else { return }
            let config = try await Task.detached(priority: .userInitiated) { () throws -> String in
                var error: NSError?
                let config = RliosBuildConfigJSON(profileText, settingsText, &error)
                if let error { throw error }
                if !RliosCheckRunConfig(config, &error), let error { throw error }
                return config
            }.value
            guard mine == switchGeneration else { return }
            // It carries the accounts' tokens for this launch: readable only once the device has been unlocked.
            try Data(config.utf8).write(to: AppGroup.activeConfigFile, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            let manager = try await prepareManager()
            guard mine == switchGeneration else { return }
            try manager.connection.startVPNTunnel()
            launched = true
            UserDefaults.standard.set(profile.id.uuidString, forKey: Self.runningKey)
        } catch {
            // One that a newer connect or a disconnect superseded has nothing to say.
            guard mine == switchGeneration else { return }
            launching = false
            Self.tunnelProfileJSON = nil
            lastError = error.localizedDescription
        }
    }

    /// Footprint of the extension against its ~50 MB jetsam budget, for the home screen.
    func memoryStatus() async -> TunnelMemory? {
        guard status == .connected, let data = await message("memory") else { return nil }
        return try? JSONDecoder().decode(TunnelMemory.self, from: data)
    }

    /// The native transports' state (RawlineMobile's NativeTransportHealth stages) for the home screen.
    func transportStatus() async -> [TransportState] {
        guard let data = await message("transport") else { return [] }
        return (try? JSONDecoder().decode([TransportState].self, from: data)) ?? []
    }

    /// The captcha a native transport waits for ("CAPTCHA_SOLVE|mode|address|..."), or nil: VK's (qWDTT,
    /// answered with its success_token) or a provider page whose cookies go back (OpenFlux, mode "cookies").
    func pendingCaptcha() async -> CaptchaRequest? {
        guard let reply = await message("captcha"), !reply.isEmpty else { return nil }
        let parts = String(decoding: reply, as: UTF8.self).split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count >= 3, parts[0] == "CAPTCHA_SOLVE", let url = URL(string: String(parts[2])),
              url.scheme == "https" else { return nil }
        return CaptchaRequest(url: url, cookies: parts[1] == "cookies")
    }

    /// Hands the web view's success_token (or "error:closed") back to the transport.
    func submitCaptcha(_ result: String) async {
        _ = await message("captcha-result:" + result)
    }

    /// The sign-in form an OpenConnect server waits for (core mobile/openconnect_auth.go), or nil.
    func pendingOpenConnectAuth() async -> OpenConnectChallenge? {
        guard let reply = await message("openconnect-auth"), !reply.isEmpty else { return nil }
        return try? JSONDecoder().decode(OpenConnectChallenge.self, from: reply)
    }

    /// Answers it; an error text from the core, or nil.
    func replyOpenConnectAuth(_ challenge: OpenConnectChallenge, values: [String: String], cancel: Bool) async -> String? {
        let object: [String: Any] = ["tag": challenge.tag, "id": challenge.challenge.id, "values": values, "cancel": cancel]
        guard let data = try? JSONSerialization.data(withJSONObject: object),
              let reply = await message("openconnect-reply:" + String(decoding: data, as: UTF8.self)) else { return nil }
        let text = String(decoding: reply, as: UTF8.self)
        return text == "ok" ? nil : text
    }

    private func message(_ text: String) async -> Data? {
        guard status == .connected || status == .connecting || status == .reasserting,
              let session = manager?.connection as? NETunnelProviderSession else { return nil }
        return await withCheckedContinuation { continuation in
            // An extension that iOS ends meanwhile never answers: the caller gets nil after a while.
            let reply = OneReply(continuation)
            DispatchQueue.global().asyncAfter(deadline: .now() + 15) { reply.send(nil) }
            do {
                try session.sendProviderMessage(Data(text.utf8)) { reply.send($0) }
            } catch {
                reply.send(nil)
            }
        }
    }

    /// Another server while the tunnel runs (RawlineMobile restarts its service on a new selection): the tunnel
    /// stops, and once it is down it starts on the new one.
    func switchTo(profile: StoredProfile, settings: VPNSettings) async {
        guard isActive else { return }
        // Only the latest switch goes on: a quicker second tap, or the user's own disconnect, supersedes it.
        switchGeneration += 1
        let mine = switchGeneration
        Self.tunnelProfileJSON = nil
        manager?.connection.stopVPNTunnel()
        for _ in 0..<100 where status != .disconnected && status != .invalid {
            try? await Task.sleep(nanoseconds: 100_000_000)
            if mine != switchGeneration { return }
        }
        guard mine == switchGeneration else { return }
        guard status == .disconnected || status == .invalid else {
            lastError = String(localized: "Прежнее подключение не завершилось вовремя. Подключитесь ещё раз.")
            return
        }
        await connect(profile: profile, settings: settings)
    }

    private var switchGeneration = 0

    /// The profile with `account` set on it and on each server of its chain or auto-select group whose
    /// transport takes a VK account (VKAccountChoice.teamsTypes): the choice in the profile menu is the
    /// group's, as the core binds every member (bindAccount). Unchanged when none does.
    static func settingAccount(_ profileJSON: String, _ account: String) throws -> String {
        var changed = false
        func set(_ any: Any) -> Any {
            guard var fields = any as? [String: Any] else { return any }
            if VKAccountChoice.teamsTypes.contains(fields["type"] as? String ?? "") {
                fields["account"] = account
                changed = true
            }
            if let members = fields["members"] as? [Any] { fields["members"] = members.map(set) }
            return fields
        }
        guard let root = try? JSONSerialization.jsonObject(with: Data(profileJSON.utf8)) else { return profileJSON }
        let result = set(root)
        guard changed else { return profileJSON }
        return String(decoding: try JSONSerialization.data(withJSONObject: result), as: UTF8.self)
    }

    /// Whether the profile, or a server of its chain or auto-select group, runs on the bound account `kind`
    /// ("vk", "max"): the core binds each group member's transport (bindAccount) and needs the account too.
    static func usesAccount(_ profileJSON: String, _ kind: String) -> Bool {
        func walk(_ any: Any?) -> Bool {
            guard let fields = any as? [String: Any] else { return false }
            if fields["account"] as? String == kind { return true }
            return (fields["members"] as? [Any])?.contains(where: walk) ?? false
        }
        return walk(try? JSONSerialization.jsonObject(with: Data(profileJSON.utf8)))
    }

    func disconnect() {
        switchGeneration += 1
        launching = false
        Self.tunnelProfileJSON = nil
        manager?.connection.stopVPNTunnel()
    }

    /// The settings with the routing this server runs under: the routing its subscription provides (unless the
    /// user turned it off), else the current route profile. The route tester builds its config the same way.
    @MainActor
    static func routedSettings(_ settingsJSON: String, profile: StoredProfile) -> String {
        guard var dict = (try? JSONSerialization.jsonObject(with: Data(settingsJSON.utf8))) as? [String: Any] else { return settingsJSON }
        if let group = profile.group, let sub = ProfileDatabase.load().subscriptions.first(where: { $0.id.uuidString == group }),
           sub.useRoute != false, let route = sub.route,
           let routeObject = try? JSONSerialization.jsonObject(with: Data(route.utf8)) {
            dict["provider_route"] = routeObject
        } else if let current = RouteProfileStore.shared.current, let object = current.coreObject {
            dict["route_profile"] = object
        } else {
            return settingsJSON
        }
        guard let data = try? JSONSerialization.data(withJSONObject: dict) else { return settingsJSON }
        return String(decoding: data, as: UTF8.self)
    }

    /// When the tunnel came up, for the home screen's timer.
    var connectedDate: Date? { status == .connected ? manager?.connection.connectedDate : nil }

    var isActive: Bool {
        [.connected, .connecting, .reasserting].contains(status)
    }
}

/// A continuation answered once: by the extension or by the deadline, whichever is first.
private final class OneReply: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Never>?

    init(_ continuation: CheckedContinuation<Data?, Never>) { self.continuation = continuation }

    func send(_ data: Data?) {
        lock.lock()
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(returning: data)
    }
}

struct TransportState: Decodable, Hashable {
    var kind: String
    var stage: String
    var workers: Int
    var restarts: Int
    var error: String

    var text: String {
        if !error.isEmpty { return "\(kind.uppercased()): \(error)" }
        let stages = ["preparing": "подготовка", "authorizing": "авторизация", "captcha": "капча", "waiting_vk": "ожидание «Первый мессенджер Пашки»",
                      "connecting": "подключение", "handshake": "рукопожатие", "workers": "запуск потоков",
                      "connected": "подключено", "reconnecting": "переподключение"]
        var line = "\(kind.uppercased()): \(stages[stage] ?? stage)"
        if workers >= 0 { line += ", потоков \(workers)" }
        if restarts > 0 { line += ", перезапусков \(restarts)" }
        return line
    }
}

struct TunnelMemory: Decodable {
    var footprint: UInt64
    var heap: UInt64
    var limit: UInt64

    var text: String {
        let mb = { (v: UInt64) in String(format: "%.1f", Double(v) / 1_048_576) }
        return "Память туннеля: \(mb(footprint)) / \(mb(limit)) МБ"
    }
}

extension NEVPNStatus {
    var title: String {
        switch self {
        case .connected: return String(localized: "Подключено")
        case .connecting: return String(localized: "Подключение…")
        case .disconnecting: return String(localized: "Отключение…")
        case .reasserting: return String(localized: "Переподключение…")
        case .disconnected: return String(localized: "Отключено")
        case .invalid: return String(localized: "Не настроено")
        @unknown default: return "?"
        }
    }
}
