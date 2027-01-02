import Foundation
import NetworkExtension
import RawlineCore
import WidgetKit

/// Owns the NETunnelProviderManager of the packet tunnel extension.
@MainActor
final class VPNController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid { didSet { Self.tunnelUp = status == .connected } }
    /// The tunnel is there to test servers through.
    @MainActor private(set) static var tunnelUp = false
    @Published var lastError: String?
    /// A start waits for the version of the server (ServerVersionDialog).
    @Published var versionQuestion: ServerVersionQuestion?
    /// When the tunnel came up, for the home screen's timer.
    @Published private(set) var connectedDate: Date?
    /// The profile the tunnel runs while it is up: tests in the app leave its remote session alone.
    @MainActor static var tunnelProfileJSON: String?
    /// The servers its routing rules go through, running beside it.
    @MainActor static var tunnelRouteJSON: [String] = []
    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    /// A start asked for here that has neither come up nor failed yet, and whether iOS has taken it: a
    /// "disconnected" seen before that belongs to the tunnel that ran earlier.
    private(set) var launching = false
    private var launched = false
    /// The server the running tunnel was started with, for an app opened again while it runs.
    private static let runningKey = "running-profile"
    private static let runningRouteKey = "running-route-servers"
    private static let routeNamesKey = "running-route-names"

    /// The server the tunnel runs through now, nil while it is down.
    static func runningID(among profiles: [StoredProfile]) -> UUID? {
        guard let json = tunnelProfileJSON else { return nil }
        if let same = profiles.first(where: { $0.json == json && $0.id.uuidString == UserDefaults.standard.string(forKey: runningKey) })
            ?? profiles.first(where: { $0.json == json }) { return same.id }
        // Edited or updated since the start.
        return UserDefaults.standard.string(forKey: runningKey).flatMap(UUID.init(uuidString:))
    }

    /// Every save of the VPN settings and the start that follows it go one at a time, the Shortcuts' own controller
    /// included: a save that overlaps another leaves whichever iOS wrote last.
    private static let turn = Turnstile()
    /// The settings are being read: a connect or a disconnect that comes first (Shortcuts, a tap at launch) waits, or it
    /// would add a second configuration or have nothing to stop.
    private var loading: Task<Void, Never>?
    /// Another server on the way: the tunnel is down in between and still wanted.
    @Published private(set) var switching = false

    init() {
        loading = Task { [weak self] in
            guard let self else { return }
            await self.readManager()
        }
    }

    func load() async {
        let reading = Task { [weak self] in
            guard let self else { return }
            await self.readManager()
        }
        loading = reading
        await reading.value
    }

    private func readManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first
            ruleMayHold = manager?.isOnDemandEnabled ?? false
            observe()
            status = manager?.connection.status ?? .invalid
            if let connection = manager?.connection { readDate(connection) }
            if isActive { recallRunning() }
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// The servers of a tunnel this app did not just start: it ran before the app opened, or iOS brought it back.
    private func recallRunning() {
        guard Self.tunnelProfileJSON == nil, let id = UserDefaults.standard.string(forKey: Self.runningKey) else { return }
        Self.tunnelProfileJSON = ProfileStore.shared.db.profiles.first { $0.id.uuidString == id }?.json
        let routed = Set(UserDefaults.standard.stringArray(forKey: Self.runningRouteKey) ?? [])
        Self.tunnelRouteJSON = ProfileStore.shared.db.profiles.filter { routed.contains($0.id.uuidString) }.map(\.json)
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
        readDate(connection)
        switch status {
        case .connected:
            launching = false
            recallRunning()
        case .disconnected, .invalid:
            if pendingStops == 0 { stopping = nil }
            guard !launching || launched else { return }
            // Down for whatever reason (the start failed, iOS or the user in Settings stopped it): no server's
            // session is held any more, and a reason, if there is one, goes on the home screen.
            let byApp = Self.tunnelProfileJSON == nil
            launching = false
            Self.tunnelProfileJSON = nil
            Self.tunnelRouteJSON = []
            guard !byApp else { return }
            if let text = try? String(contentsOf: AppGroup.startErrorFile, encoding: .utf8), !text.isEmpty {
                try? FileManager.default.removeItem(at: AppGroup.startErrorFile)
                lastError = text
                return
            }
            let mine = Self.generation
            connection.fetchLastDisconnectError { [weak self] error in
                guard let text = error?.localizedDescription else { return }
                Task { @MainActor in
                    guard let self, Self.generation == mine, !self.isActive, self.lastError == nil else { return }
                    self.lastError = text
                }
            }
        default:
            break
        }
    }

    /// iOS fills in its date a moment after it says "connected"; until then the timer counts from now.
    private func readDate(_ connection: NEVPNConnection) {
        guard connection.status == .connected else {
            if connection.status != .reasserting { connectedDate = nil }
            return
        }
        if let date = connection.connectedDate, date <= Date() {
            if connectedDate != date { connectedDate = date }
            return
        }
        if connectedDate == nil { connectedDate = Date() }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            guard let self, connection.status == .connected, let date = connection.connectedDate, date <= Date() else { return }
            self.connectedDate = date
        }
    }

    /// The kill switch as far as iOS lets an app go without a managed device: a "connect always" rule, under which the
    /// system starts the tunnel again whenever it is down (a dropped tunnel, a restart of the phone).
    private static func setKillSwitch(_ on: Bool, _ manager: NETunnelProviderManager) {
        manager.onDemandRules = on ? [NEOnDemandRuleConnect()] : nil
        manager.isOnDemandEnabled = on
    }

    /// The switch in the settings: it holds from now on when a tunnel runs, else from the next connection.
    func applyKillSwitch(_ on: Bool) async {
        // A start on its way was given the settings of a moment ago: it takes this one.
        Self.killSwitchNow = on
        await loading?.value
        await Self.turn.enter()
        defer { Self.turn.leave() }
        guard let manager else { return }
        try? await manager.loadFromPreferences()
        // Looked at now: a disconnect may have come while this one waited.
        guard on ? (isActive || launching && launched) && pendingStops == 0 : manager.isOnDemandEnabled || manager.onDemandRules != nil else { return }
        Self.setKillSwitch(on, manager)
        if on { ruleMayHold = true }
        do {
            try await manager.saveToPreferences()
            ruleMayHold = on
            try await manager.loadFromPreferences()
        } catch { lastError = error.localizedDescription }
    }

    /// Stops the tunnel for good: with the kill switch on, iOS would start it again at once.
    private func stopTunnel() {
        // At once where nothing brings it back; whether something does, the saved settings tell below.
        if !ruleMayHold, stopping == nil { manager?.connection.stopVPNTunnel() }
        let before = stopping
        pendingStops += 1
        stopping = Task { [weak self] in
            // A second press while the first one still saves: its turn comes after that.
            await before?.value
            guard let self else { return }
            await self.loading?.value
            await Self.turn.enter()
            await self.endTunnel()
            Self.turn.leave()
            self.pendingStops -= 1
            let status = self.manager?.connection.status ?? .invalid
            if self.pendingStops == 0, status == .disconnected || status == .invalid { self.stopping = nil }
        }
    }

    /// Waits until the stop asked for has reached iOS.
    func stopped() async { await stopping?.value }

    /// Turns the rule off when it is on and stops the tunnel. Under `turn`. The settings are read again: the widget and
    /// the Control Center switch, processes of their own, turn the rule on too.
    private func endTunnel() async {
        guard let manager else { return }
        try? await manager.loadFromPreferences()
        if ruleMayHold || manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            do {
                try await manager.saveToPreferences()
                ruleMayHold = false
            } catch {
                // Not saved, the rule still holds and iOS brings the tunnel back: the user has to know.
                lastError = error.localizedDescription
            }
        }
        manager.connection.stopVPNTunnel()
    }

    /// A stop that first turns the kill switch off, until the tunnel is down. The next start waits for it, or it
    /// would stop that one.
    private var stopping: Task<Void, Never>?
    private var pendingStops = 0
    /// Whether iOS may still have the kill switch's rule: what was saved last, not what the manager holds here.
    private var ruleMayHold = false
    /// The kill switch as switched since the latest connect began; nil when it was not touched.
    private static var killSwitchNow: Bool?

    private func prepareManager(killSwitch: Bool) async throws -> NETunnelProviderManager {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroup.tunnelBundleIdentifier
        proto.serverAddress = "Rawline"
        proto.disconnectOnSleep = false
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Rawline"
        manager.isEnabled = true
        Self.setKillSwitch(killSwitch, manager)
        if killSwitch { ruleMayHold = true }
        try await manager.saveToPreferences()
        ruleMayHold = killSwitch
        try await manager.loadFromPreferences()
        self.manager = manager
        observe()
        return manager
    }

    /// Builds and checks the config in the app (where memory is not tight), then starts the extension.
    func connect(profile: StoredProfile, settings: VPNSettings) async {
        // A disconnect, a server switch or another connect while this one waits (token refresh, the core's
        // build, the preferences) supersedes it: it neither writes the config nor starts the tunnel.
        let mine = begin()
        if let question = ServerVersionQuestion(profile, settings: settings) {
            launching = false
            switching = false
            Self.tunnelProfileJSON = nil
            versionQuestion = question
            return
        }
        Self.tunnelProfileJSON = profile.json
        launching = true
        launched = false
        switching = false
        lastError = nil
        Self.killSwitchNow = nil
        try? FileManager.default.removeItem(at: AppGroup.startErrorFile)
        await loading?.value
        // Pressed while the last tunnel is still going down: iOS would drop the start, so it waits for the end.
        let stopped = stopping
        await stopped?.value
        if superseded(mine) { return }
        let notStopped = lastError // the kill switch could not be turned off
        lastError = nil
        func goingDown() -> Bool {
            let status = manager?.connection.status ?? .invalid
            return status == .disconnecting || stopped != nil && status != .disconnected && status != .invalid
        }
        for _ in 0..<200 where goingDown() {
            try? await Task.sleep(nanoseconds: 100_000_000)
            if superseded(mine) { return }
        }
        if goingDown() {
            // iOS would drop the start without a word.
            launching = false
            Self.tunnelProfileJSON = nil
            lastError = notStopped ?? String(localized: "Прежнее подключение не завершилось вовремя. Подключитесь ещё раз.")
            return
        }
        do {
            var settings = settings
            if settings.dashboard, let path = Dashboard.install() { settings.dashboardPath = path }
            let isFullConfig = profile.type == "fullconfig"
            if !isFullConfig, settings.warpAll, GlobalWarp.profile(settings.warpProfile, in: ProfileStore.shared.db.profiles) == nil {
                throw NSError(domain: "Rawline", code: 3, userInfo: [NSLocalizedDescriptionKey:
                    String(localized: "WARP для всего трафика включён, но профиль WARP не выбран или удалён: выберите его в настройках Cloudflare WARP")])
            }
            settings.bundledRuleSets = await Task.detached { BundledRuleSets.install() }.value
            var settingsJSON = settings.json
            if !isFullConfig {
                settingsJSON = Self.routedSettings(settingsJSON, profile: profile)
            }
            let (profileJSON, accounts) = try await Self.withAccounts(profile)
            var routed: [StoredProfile] = []
            if var dict = (try? JSONSerialization.jsonObject(with: Data(settingsJSON.utf8))) as? [String: Any] {
                dict.merge(accounts) { $1 }
                // Each server a rule goes through runs on its own accounts.
                if !isFullConfig, var servers = dict["route_servers"] as? [String: [String: Any]] {
                    let known = ProfileDatabase.load().profiles
                    for id in servers.keys {
                        guard let server = known.first(where: { $0.id.uuidString == id }) else { continue }
                        let (json, own) = try await Self.withAccounts(server)
                        servers[id] = own.merging(["profile": try JSONSerialization.jsonObject(with: Data(json.utf8))]) { $1 }
                        routed.append(server)
                    }
                    dict["route_servers"] = servers
                }
                // Its session is the tunnel's too: the tests leave it alone.
                if !isFullConfig, settings.warpAll, let warp = GlobalWarp.profile(settings.warpProfile, in: ProfileStore.shared.db.profiles) { routed.append(warp) }
                settingsJSON = String(decoding: try JSONSerialization.data(withJSONObject: dict), as: UTF8.self)
            }
            // Building and checking the config is the core's work (tens of milliseconds, more for Xray): off the
            // main thread, so the connect button keeps its frames while it runs.
            let (profileText, settingsText) = (profileJSON, settingsJSON)
            if superseded(mine) { return }
            let config = try await Task.detached(priority: .userInitiated) { () throws -> String in
                var error: NSError?
                let config = RliosBuildConfigJSON(profileText, settingsText, &error)
                if let error { throw error }
                if !RliosCheckRunConfig(config, &error), let error { throw error }
                return config
            }.value
            await Self.turn.enter()
            defer { Self.turn.leave() }
            // Looked at again with the turn: what it waited for may have been a stop.
            for _ in 0..<100 where manager?.connection.status == .disconnecting && mine == Self.generation {
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
            if superseded(mine) { return }
            // It carries the accounts' tokens for this launch: readable only once the device has been unlocked.
            try Data(config.utf8).write(to: AppGroup.activeConfigFile, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            let killSwitch = Self.killSwitchNow ?? settings.killSwitch
            let manager = try await prepareManager(killSwitch: killSwitch)
            if superseded(mine) {
                // The kill switch just saved would start the tunnel by itself, on a server no longer wanted.
                if killSwitch { await endTunnel() }
                return
            }
            try manager.connection.startVPNTunnel()
            launched = true
            Self.tunnelRouteJSON = routed.map(\.json)
            UserDefaults.standard.set(profile.id.uuidString, forKey: Self.runningKey)
            UserDefaults.standard.set(routed.map(\.id.uuidString), forKey: Self.runningRouteKey)
            let names = ((try? JSONSerialization.jsonObject(with: Data(config.utf8))) as? [String: Any])?["route_names"] as? [String]
            UserDefaults.standard.set(names ?? [], forKey: Self.routeNamesKey)
        } catch {
            // One that a newer connect or a disconnect superseded has nothing to say.
            if superseded(mine) { return }
            launching = false
            Self.tunnelProfileJSON = nil
            lastError = error.localizedDescription
        }
    }

    /// The server's JSON on the account chosen for it, and the settings its transport reads that account from.
    static func withAccounts(_ profile: StoredProfile) async throws -> (String, [String: Any]) {
        var json = profile.json
        var accounts: [String: Any] = [:]
        // What was chosen in the server's settings: the transport takes TURN from guest calls or that account's
        // (RawlineMobile's AccountLab.turnAccount).
        switch TurnChoice.of(profile) {
        case .profile:
            // A profile that only asks for an account runs on guest calls until one is added. A Keychain that does not
            // answer yet is not the same as no account.
            switch TurnChoice.own(profile) {
            case "vk": for slot in VKAccountStore.available { try VKAccountStore.slot(slot).reload() }
            case "max": try MAXAccountStore.shared.reload()
            default: break
            }
            if TurnChoice.effective(profile) == .teams { json = try settingAccount(json, "teams") }
        case .teams: json = try settingAccount(json, "teams")
        case .first: json = try settingAccount(json, "vk")
        case .second: json = try settingAccount(json, "max")
        }
        // A bound account gets a fresh calls token for this launch only.
        if usesAccount(json, "vk") { accounts["vk_account"] = try await VKAccountChoice.account(for: profile) }
        if usesAccount(json, "max") {
            accounts["max_account"] = try MAXAccountStore.shared.settingsValue(slot: MAXAccountChoice.slot(for: profile))
        }
        return (json, accounts)
    }

    /// The servers as a test takes them: each on the account chosen for it, as when it connects. One whose account is
    /// gone or refused says so instead of being measured on something else.
    /// Those the running tunnel is connected to are tested through it (ProfileStore.throughTunnel); `ping`: only the delay.
    static func testJSON(_ profiles: [StoredProfile], ping: Bool = false) async -> [String] {
        var out: [String] = []
        for var profile in profiles {
            if let held = ProfileStore.throughTunnel(profile, ping: ping) {
                guard held != RliosBusy else {
                    let fields = (try? JSONSerialization.jsonObject(with: Data(profile.json.utf8))) as? [String: Any] ?? [:]
                    let answer = refused(fields, String(localized: "занят туннелем"))
                    out.append((try? JSONSerialization.data(withJSONObject: answer)).map { String(decoding: $0, as: UTF8.self) } ?? profile.json)
                    continue
                }
                profile.json = held
                // Through the tunnel no relay is asked for, so no account either.
                if ProfileFormFields.object(held)?["type"] as? String == "socks" { out.append(held); continue }
            }
            guard TurnChoice.takes(profile) else { out.append(profile.json); continue }
            var problem: String?
            var (json, accounts): (String, [String: Any]) = (profile.json, [:])
            do { (json, accounts) = try await withAccounts(profile) } catch { problem = error.localizedDescription }
            guard var fields = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any] else { out.append(json); continue }
            for (key, value) in accounts { fields["test_" + key] = value }
            if let problem { fields = refused(fields, problem) }
            out.append((try? JSONSerialization.data(withJSONObject: fields)).map { String(decoding: $0, as: UTF8.self) } ?? json)
        }
        return out
    }

    private static func refused(_ fields: [String: Any], _ reason: String) -> [String: Any] {
        var fields = fields
        fields["supported"] = false
        fields["note"] = reason
        if let members = fields["members"] as? [[String: Any]] { fields["members"] = members.map { refused($0, reason) } }
        return fields
    }

    /// An outbound's name for the screens: the selected server for "proxy" and the parts of it, a rule's server
    /// by its own name (rlios.RouteServerTag), anything else as it is.
    static func outboundTitle(_ tag: String, selected: String?, routed: [String]? = nil) -> String {
        if tag == "proxy" || tag.hasPrefix("proxy-") { return selected ?? tag }
        if tag.hasPrefix("route-"), let n = tag.split(separator: "-").dropFirst().first.flatMap({ Int($0) }) {
            let names = routed ?? UserDefaults.standard.stringArray(forKey: routeNamesKey) ?? []
            if names.indices.contains(n - 1) { return names[n - 1] }
        }
        return tag
    }

    /// A connection's outbounds ("proxy → proxy-1") as names, repeats left out.
    static func routeTitle(_ chain: String, selected: String?) -> String {
        var out: [String] = []
        for tag in chain.components(separatedBy: " → ") where !tag.isEmpty {
            let name = outboundTitle(tag, selected: selected)
            if out.last != name { out.append(name) }
        }
        return out.joined(separator: " → ")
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

    /// What the auto-select group's own selector says of its servers, by tag; empty for a plain one.
    func autoSelectStates() async -> [String: String] {
        guard let data = await message("auto-select") else { return [:] }
        return (try? JSONSerialization.jsonObject(with: data) as? [String: String]) ?? [:]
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
        // Wanted, not only up: a choice made between two servers, when the tunnel is down, counts too.
        guard wantsTunnel else { return }
        // Only the latest switch goes on: a quicker second tap, or the user's own disconnect, supersedes it.
        let mine = begin()
        switching = true
        launching = false
        Self.tunnelProfileJSON = nil
        stopTunnel()
        for _ in 0..<100 where status != .disconnected && status != .invalid {
            try? await Task.sleep(nanoseconds: 100_000_000)
            if superseded(mine) { return }
        }
        if superseded(mine) { return }
        guard status == .disconnected || status == .invalid else {
            switching = false
            lastError = String(localized: "Прежнее подключение не завершилось вовремя. Подключитесь ещё раз.")
            return
        }
        await connect(profile: profile, settings: settings)
    }

    /// The running tunnel, or the one on its way, takes what changed in the settings, the routing or the server.
    func reload(_ store: ProfileStore) {
        guard wantsTunnel, let selected = store.selected, selected.supported else { return }
        Task { await switchTo(profile: selected, settings: store.settings) }
    }

    /// The latest connect, disconnect or switch in this process, and the latest one of this controller.
    private static var generation = 0
    private var own = 0

    private func begin() -> Int {
        Self.generation += 1
        own = Self.generation
        return own
    }

    /// Whether something newer took over. When that was another controller, this one has nothing on its way any more.
    private func superseded(_ mine: Int) -> Bool {
        guard mine != Self.generation else { return false }
        if own == mine {
            launching = false
            switching = false
        }
        return true
    }

    /// The profile with `account` set on it and on each server of its chain or auto-select group whose
    /// transport takes a VK account (VKAccountChoice.teamsTypes): the choice in the profile menu is the
    /// group's, as the core binds every member (bindAccount). Unchanged when none does.
    static func settingAccount(_ profileJSON: String, _ account: String) throws -> String {
        var changed = false
        func set(_ any: Any) -> Any {
            guard var fields = any as? [String: Any] else { return any }
            if VKAccountChoice.teamsTypes.contains(fields["type"] as? String ?? ""), !TurnChoice.direct(fields) {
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
        _ = begin()
        launching = false
        switching = false
        Self.tunnelProfileJSON = nil
        stopTunnel()
    }

    /// The settings with the routing this server runs under: the routing its subscription provides (unless the
    /// user turned it off), else the current route profile. The route tester builds its config the same way.
    @MainActor
    static func routedSettings(_ settingsJSON: String, profile: StoredProfile) -> String {
        guard var dict = (try? JSONSerialization.jsonObject(with: Data(settingsJSON.utf8))) as? [String: Any] else { return settingsJSON }
        let db = ProfileDatabase.load()
        let warp = dict["warp_all"] as? Bool == true
            ? GlobalWarp.profile((dict["warp_profile"] as? String).flatMap(UUID.init(uuidString:)), in: db.profiles) : nil
        if let warp, let object = try? JSONSerialization.jsonObject(with: Data(warp.json.utf8)) {
            dict["warp"] = object
        }
        if let group = profile.group, let sub = db.subscriptions.first(where: { $0.id.uuidString == group }),
           sub.useRoute != false, let route = sub.route,
           let routeObject = try? JSONSerialization.jsonObject(with: Data(route.utf8)) {
            dict["provider_route"] = routeObject
            ProfileStore.fetchProviderGeo(route)
        } else if var current = RouteProfileStore.shared.current {
            var servers: [String: Any] = [:]
            for i in current.rules.indices {
                guard let id = current.rules[i].server else { continue }
                // The selected server itself: the main outbound, not a second copy of it.
                // (The WARP everything leaves through is the core's to recognise: addRouteServers.)
                if id == profile.id { current.rules[i].server = nil; continue }
                guard !current.rules[i].disabled, let server = db.profiles.first(where: { $0.id == id }),
                      let object = try? JSONSerialization.jsonObject(with: Data(server.json.utf8)) else { continue }
                servers[id.uuidString] = ["profile": object]
            }
            if let object = current.coreObject {
                dict["route_profile"] = object
                if let dns = current.remoteDNS, !dns.isEmpty { dict["remote_dns"] = dns }
                if let dns = current.directDNS, !dns.isEmpty { dict["direct_dns"] = dns }
                if !servers.isEmpty { dict["route_servers"] = servers }
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: dict) else { return settingsJSON }
        return String(decoding: data, as: UTF8.self)
    }

    var isActive: Bool {
        [.connected, .connecting, .reasserting].contains(status)
    }

    /// Up, starting or between two servers: what the user changes now must reach the tunnel.
    var wantsTunnel: Bool { isActive || launching || switching }
}

/// One at a time, in the order of asking.
@MainActor
private final class Turnstile {
    private var busy = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func enter() async {
        guard busy else { busy = true; return }
        await withCheckedContinuation { waiting.append($0) }
    }

    func leave() {
        if waiting.isEmpty { busy = false } else { waiting.removeFirst().resume() }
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
        let stages = ["preparing": "подготовка", "authorizing": "авторизация", "captcha": "капча", "waiting_vk": "ожидание VK",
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
