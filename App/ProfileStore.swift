import Foundation
import SwiftUI
import RawlineCore
import UIKit

@MainActor
final class ProfileStore: ObservableObject {
    /// The one store of the app process (the UI and the background subscription refresh).
    static let shared = ProfileStore()

    @Published private(set) var db = ProfileDatabase.load() { didSet { dbVersion &+= 1 } }
    /// Move on with every change of the servers and of the pings: what is made of them is made once (HomeServers).
    private(set) var dbVersion = 0
    private(set) var latencyVersion = 0
    private var counts: (version: Int, groups: [String: Int]) = (-1, [:])

    /// How many servers a group has; "" is the user's own.
    func count(_ group: String) -> Int {
        if counts.version != dbVersion {
            counts = (dbVersion, db.profiles.reduce(into: [:]) { $0[$1.group ?? "", default: 0] += 1 })
        }
        return counts.groups[group] ?? 0
    }
    @Published var settings = VPNSettings.load()
    @Published var message: String?
    @Published var pendingAccountTransfer: String?
    /// The group an import has just gone to, for the home screen to show; `home`: from any screen above it too.
    struct Revealed: Equatable {
        var group: String
        var home: Bool
    }
    @Published var revealed: Revealed?
    /// A link with several servers, waiting for the user's choice of where they go.
    struct ServerSet: Identifiable {
        let id = UUID()
        var link: String
        /// The servers as the parser gave them.
        var output: String
        var name: String
        var count: Int
        var group: String
    }
    @Published var offeredSet: ServerSet?
    /// Last URL-test result per profile: milliseconds, or -1 for a failure.
    @Published private(set) var latency: [UUID: Int] = [:] { didSet { latencyVersion &+= 1 } }
    @Published private(set) var testing = false
    private var testCallback: URLTestCallback?
    /// Exit IP and country per profile ("203.0.113.5 · DE"), or the error.
    @Published private(set) var exitInfo: [UUID: String] = [:]
    /// What the last service check of each server found; shown while its total is.
    private var services: [UUID: [ServiceMark]] = [:]
    /// The servers a speed test still has to measure: their rows show the gauge.
    @Published private(set) var measuring: Set<UUID> = []
    private var ipCallbacks: [UUID: IPTestCallback] = [:]
    private var extraTestCallback: AnyObject?
    @Published private(set) var testRun = 0
    /// Moves on when an update changed the routing the selected server runs under: a running tunnel reloads.
    @Published private(set) var routeChanges = 0
    /// Moves on when the running tunnel's server was deleted: the tunnel stops.
    @Published private(set) var stops = 0
    /// Servers whose ping is under way: each shows its spinner until its own result comes.
    @Published private(set) var pinging: Set<UUID> = []
    /// Subscriptions being fetched: their refresh arrows turn meanwhile.
    @Published private(set) var updating: Set<UUID> = []

    /// The servers file could not be read when the store loaded (before the first unlock): nothing is saved
    /// over it until reloadIfUnread() reads it.
    private var unread = ProfileDatabase.unreadable
    /// The same for the settings: defaults are never saved over a file that could not be read.
    private var settingsUnread = VPNSettings.unreadable

    private static let latencyKey = "profile-latency"

    init() {
        upgradeEngines()
        if !unread {
            TurnChoice.settle(db.profiles)
            loadLatency()
        }
    }

    private func loadLatency() {
        guard let raw = UserDefaults.standard.dictionary(forKey: Self.latencyKey) as? [String: Int] else { return }
        let valid = Set(db.profiles.map(\.id))
        var loaded: [UUID: Int] = [:]
        for (k, v) in raw {
            if let id = UUID(uuidString: k), valid.contains(id) { loaded[id] = v }
        }
        if !loaded.isEmpty { latency = loaded }
    }

    private func saveLatency() {
        let valid = Set(db.profiles.map(\.id))
        var raw: [String: Int] = [:]
        for (id, ms) in latency where valid.contains(id) { raw[id.uuidString] = ms }
        if raw.isEmpty {
            UserDefaults.standard.removeObject(forKey: Self.latencyKey)
        } else {
            UserDefaults.standard.set(raw, forKey: Self.latencyKey)
        }
    }

    /// Reads the servers again when the first load could not (the app became active after an unlock).
    func reloadIfUnread() {
        if settingsUnread {
            let fresh = VPNSettings.load()
            if !VPNSettings.unreadable {
                settingsUnread = false
                settings = fresh
            }
        }
        guard unread else { return }
        let fresh = ProfileDatabase.load()
        guard !ProfileDatabase.unreadable else { return }
        db = fresh
        unread = false
        upgradeEngines()
        TurnChoice.settle(db.profiles)
        loadLatency()
    }

    /// Servers saved before VLESS REALITY moved to Xray (as RawlineMobile runs it) move now, from
    /// their link: sing-box's REALITY failed "reality verification failed" where Xray connects.
    private func upgradeEngines() {
        var changed = false
        var profiles = db.profiles
        // One that is on Xray already has nowhere to move: parsing hundreds of them held up every launch.
        for index in profiles.indices where profiles[index].type == "vless" && profiles[index].link != nil && !profiles[index].json.contains("\"xray\":{") {
            var error: NSError?
            let upgraded = RliosUpgradeProfile(profiles[index].json, &error)
            if error == nil, !upgraded.isEmpty {
                profiles[index].json = upgraded
                changed = true
            }
        }
        if changed {
            db.profiles = profiles
            try? db.save()
        }
    }

    var selected: StoredProfile? {
        db.profiles.first { $0.id == db.selected } ?? db.profiles.first { $0.supported }
    }

    func select(_ profile: StoredProfile) {
        db.selected = profile.id
        guard !unread else { return }
        // Nothing else has changed: the file of a large subscription is written without holding up the screen.
        db.saveLater { [weak self] error in self?.message = error.localizedDescription }
    }

    func delete(at offsets: IndexSet, in list: [StoredProfile]) {
        let ids = Set(offsets.map { list[$0].id })
        stopIfRunning(ids)
        db.profiles.removeAll { ids.contains($0.id) }
        persist()
    }

    /// The server the tunnel runs through is being deleted: the tunnel goes down with it, as on Android, or it would run
    /// on through a server that is no longer in the list.
    private func stopIfRunning(_ ids: Set<UUID>) {
        guard let running = VPNController.runningID(among: db.profiles), ids.contains(running) else { return }
        stops += 1
    }

    /// Drops what a test found unfit, except the server the tunnel runs through now. Returns how many went.
    @discardableResult
    func remove(_ ids: Set<UUID>) -> Int {
        let kept = VPNController.tunnelProfileJSON == nil ? nil : db.selected
        let before = db.profiles.count
        db.profiles.removeAll { ids.contains($0.id) && $0.id != kept }
        persist()
        return before - db.profiles.count
    }

    /// Puts a server into another group ("" is the server list). In a subscription it counts as made here, so the
    /// subscription's update leaves it alone.
    func move(_ profile: StoredProfile, to group: String) {
        move([profile], to: group)
    }

    func move(_ profiles: [StoredProfile], to group: String) {
        let ids = Set(profiles.map(\.id))
        guard !ids.isEmpty else { return }
        var moved: [StoredProfile] = []
        db.profiles.removeAll { p in
            guard ids.contains(p.id) else { return false }
            var copy = p
            copy.group = group.isEmpty ? nil : group
            copy.local = group.isEmpty ? nil : true
            moved.append(copy)
            return true
        }
        db.profiles.append(contentsOf: moved)
        persist()
    }

    func duplicate(_ profiles: [StoredProfile]) {
        guard !profiles.isEmpty else { return }
        for p in profiles {
            var copy = p
            copy.id = UUID()
            copy.local = p.group == nil ? nil : true
            db.profiles.append(copy)
        }
        persist()
    }

    /// The group open on the home screen: single servers go into it (Rawline's import into a group).
    private var importGroup: String { UserDefaults.standard.string(forKey: "homeGroup") ?? "" }

    /// Clipboard, QR or typed text: links, base64 subscription bodies or sing-box JSON. An http(s)
    /// subscription URL is added as a subscription and fetched.
    func importText(_ text: String) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("rawline-acc://v1/") {
            pendingAccountTransfer = trimmed
            return
        }
        // The accounts profile of older versions holds tokens: it is no server, and no error may quote it.
        if trimmed.contains("rawline_accounts") {
            message = String(localized: "Профили аккаунтов больше не поддерживаются. Войдите в аккаунт в настройках сервера: Изменить → стрелка у «Источника TURN»")
            return
        }
        // mrttsub:// links carry their servers in themselves: each becomes a subscription of its own, by the name it has.
        let inline = InlineSubscription.find(trimmed)
        if !inline.isEmpty {
            for sub in inline where !sub.name.isEmpty { await addSubscription(url: sub.link, name: sub.name) }
            if inline.contains(where: \.name.isEmpty) { message = InlineSubscription.damaged }
            return
        }
        // A route profile (rawline://route, remoteroute, or its JSON): shown first, added on the user's yes.
        if RouteImports.isRouteLink(trimmed) {
            await RouteImports.shared.open(trimmed)
            return
        }
        // The options of zapret2, ByeDPI or NoDPI, or a whole .bat with them.
        if DpiClient.looksLikeStrategy(trimmed) {
            do { addServers("[" + (try await DpiClient.profile(strategy: trimmed)) + "]") } catch { message = error.localizedDescription }
            return
        }
        // happ://, incy:// and ssconnect.app links, encrypted ones included (rlios subscription.go).
        var providerError: NSError?
        let provider = RliosOpenProviderLink(trimmed, &providerError)
        if let providerError {
            message = providerError.localizedDescription
            return
        }
        if let data = provider.data(using: .utf8),
           let link = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let content = link["data"] as? String {
            let encrypted = link["encrypted"] as? Bool ?? false
            if let url = URL(string: content), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), !content.contains("\n") {
                let name = (link["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (link["provider"] as? String ?? url.host ?? "")
                await addSubscription(url: content, name: name, hidden: encrypted)
            } else if content != trimmed {
                await importText(content)
            }
            return
        }
        if let url = URL(string: trimmed), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), !trimmed.contains("\n"),
           url.path.count > 1 || (url.query != nil && !Self.isProxyLink(trimmed)) {
            await addSubscription(url: trimmed)
            return
        }
        var error: NSError?
        RliosSetSplitBalancers(settings.splitBalancers)
        let output = RliosParseLinks(text, &error)
        if let error {
            message = error.localizedDescription
            return
        }
        // One rawline://add link with several servers: a subscription of its own or this group, as the user says.
        if RliosIsInlineSubscription(trimmed) {
            let servers = StoredProfile.fromParserOutput(output, group: nil)
            if servers.count > 1 {
                // The menu or the window it was asked from is still closing, and a sheet asked for meanwhile never opens.
                try? await Task.sleep(nanoseconds: 600_000_000)
                let group = db.subscriptions.first { $0.id.uuidString == importGroup }?.name ?? String(localized: "Список серверов")
                offeredSet = ServerSet(link: trimmed, output: output, name: servers[0].name, count: servers.count, group: group)
                return
            }
        }
        addServers(output)
    }

    /// Servers read from a link or a text, into the group open on the home screen.
    func addServers(_ output: String) {
        let place = db.subscriptions.contains { $0.id.uuidString == importGroup } ? importGroup : nil
        var added = StoredProfile.fromParserOutput(output, group: place)
        if place != nil { for i in added.indices { added[i].local = true } }
        db.profiles.append(contentsOf: added)
        if db.selected == nil { db.selected = added.first(where: \.supported)?.id }
        persist()
        if !added.isEmpty { revealed = Revealed(group: place ?? "", home: false) }
        message = String(localized: "Добавлено профилей: \(added.count)")
        // rlios' filesNote: the server named files of the device it came from.
        if added.contains(where: { $0.note?.contains("file paths removed") == true }) {
            message = String(localized: "Добавлено профилей: \(added.count). Пути к файлам сертификатов и ключей убраны: этих файлов здесь нет, вставьте их содержимое")
        }
    }

    /// An HTTP proxy's link may carry parameters (?path=, ?security=…): the parser tells it from a subscription's.
    private static func isProxyLink(_ link: String) -> Bool {
        var error: NSError?
        _ = RliosParseLinks(link, &error)
        return error == nil
    }

    /// Writes the answer to ``ServerVersionQuestion`` into the profile; nil when it is gone meanwhile.
    func chooseVersion(of question: ServerVersionQuestion, _ version: String) throws -> StoredProfile? {
        guard let i = db.profiles.firstIndex(where: { $0.id == question.profile.id }) else { return nil }
        let old = db.profiles[i]
        // An update may have brought the version while the window was open; from the menu the old one is dropped first.
        let base = question.settings == nil ? RliosForgetServerVersion(old.json) : old.json
        if RliosUnknownServerVersions(base).isEmpty { return old }
        var error: NSError?
        let json = RliosChooseServerVersion(base, version, &error)
        if let error { throw error }
        guard var profile = StoredProfile.fromParserOutput("[" + json + "]", group: nil).first else { throw CocoaError(.coderReadCorrupt) }
        profile.id = old.id
        profile.group = old.group
        profile.local = old.local
        db.profiles[i] = profile
        persist()
        return profile
    }

    /// Saves the editor's result: a new profile (`replacing` nil) or an edited one, which keeps its id and its place in
    /// the subscription. The provider's own version comes back with the next update, as in the other Rawline apps; a
    /// server to keep as edited is moved to another group.
    func saveEdited(profileJSON: String, replacing old: StoredProfile?, group: String? = nil, local: Bool? = nil) throws {
        var error: NSError?
        // A server whose version is not chosen yet can still be edited.
        let config = RliosBuildConfigJSON(RliosAssumeServerVersion(profileJSON), settings.json, &error)
        if let error { throw error }
        if !RliosCheckRunConfig(config, &error), let error { throw error }
        guard var profile = StoredProfile.fromParserOutput("[" + profileJSON + "]", group: nil).first else {
            throw CocoaError(.coderReadCorrupt)
        }
        if let old, let i = db.profiles.firstIndex(where: { $0.id == old.id }) {
            profile.id = old.id
            // An edited server stays in its subscription.
            profile.group = old.group
            profile.local = old.local
            db.profiles[i] = profile
        } else {
            profile.group = group
            profile.local = local
            db.profiles.append(profile)
            if db.selected == nil { db.selected = profile.id }
        }
        persist()
    }

    /// Saves a WARP that has just connected as a profile of its own in the group ("" is the server list); with a server,
    /// also the chain that goes through it first. Its id.
    func keepWarp(_ json: String, name: String, group: String, chainAfter server: UUID?) throws -> UUID {
        let warp = WarpProfiles.named(json, name)
        // The group may have gone while Cloudflare answered.
        let place = db.subscriptions.contains { $0.id.uuidString == group } ? group : nil
        try saveEdited(profileJSON: warp, replacing: nil, group: place, local: true)
        guard let id = db.profiles.last?.id else { throw CocoaError(.coderReadCorrupt) }
        message = String(localized: "WARP добавлен")
        if let first = db.profiles.first(where: { $0.id == server }) {
            do {
                var error: NSError?
                let chain = RliosNewGroupJSON("chain", first.name + " → " + name, "[" + first.json + "," + warp + "]", &error)
                if let error { throw error }
                try saveEdited(profileJSON: chain, replacing: nil, group: place, local: true)
            } catch {
                message = String(localized: "WARP создан, но цепочка не собрана: \(error.localizedDescription)")
            }
        }
        // The first one is ready for the switch right away; the switch itself stays the user's.
        if GlobalWarp.profile(settings.warpProfile, in: db.profiles) == nil {
            settings.warpProfile = id
            saveSettings()
        }
        return id
    }

    /// Saves new DPI bypasses into the group ("" is the server list).
    func keepBypasses(_ profiles: [String], group: String) throws {
        let place = db.subscriptions.contains { $0.id.uuidString == group } ? group : nil
        for json in profiles { try saveEdited(profileJSON: json, replacing: nil, group: place, local: true) }
        message = profiles.count == 1 ? String(localized: "Обход DPI добавлен") : String(localized: "Добавлено обходов DPI: \(profiles.count)")
    }

    func addSubscription(url: String, name: String? = nil, hidden: Bool = false) async {
        if let existing = db.subscriptions.first(where: { $0.url == url }) {
            revealed = Revealed(group: existing.id.uuidString, home: true)
            await update(existing)
            return
        }
        var sub = Subscription(name: name ?? URL(string: url)?.host ?? url, url: url)
        if hidden { sub.hidden = true }
        // Such a link says the same every time: nothing to fetch on a schedule.
        if RliosIsInlineSubscription(url) { sub.autoUpdate = false }
        db.subscriptions.append(sub)
        persist()
        // Its window opens at once and fills when the servers have come.
        revealed = Revealed(group: sub.id.uuidString, home: true)
        await update(sub)
    }

    func updateAll(silent: Bool = false) async {
        for sub in db.subscriptions { await update(sub, silent: silent) }
    }

    /// Fetches a subscription the way RawlineMobile does (SubscriptionClient, RequestIdentity): Happ's user agent,
    /// HWID headers when enabled, Happ's encrypted responses, the provider's metadata, routing and name filters.
    /// Goes through the tunnel when the VPN is on.
    func update(_ sub: Subscription, silent: Bool = false) async {
        let inline = RliosIsInlineSubscription(sub.url)
        guard let url = inline ? URL(fileURLWithPath: "/") : URL(string: sub.url), !updating.contains(sub.id) else { return }
        updating.insert(sub.id)
        defer { updating.remove(sub.id) }
        do {
            // A link that carries its servers is its own content: read again, without the network.
            if inline, !RliosReadsInlineSubscription(sub.url) { throw InlineSubscription.Damaged() }
            let (body, headers, finalURL): (String, [String: String], String) = try await inline ? (sub.url, [:], "")
                : Self.fetch(url, hwid: settings.subscriptionHWID,
                             timeout: sub.timeoutSeconds ?? settings.subscriptionTimeout,
                             userAgent: sub.userAgent.flatMap { $0.isEmpty ? nil : $0 } ?? settings.userAgent,
                             insecure: sub.allowInsecureRequests == true)
            var error: NSError?
            let headerJSON = String(decoding: (try? JSONSerialization.data(withJSONObject: headers)) ?? Data("{}".utf8), as: UTF8.self)
            let tag = headers.first { $0.key.caseInsensitiveCompare("Encrypt-Tag") == .orderedSame }?.value ?? ""
            let text = RliosDecryptSubscriptionResponse(finalURL, body, tag, sub.url, &error)
            if let error { throw error }
            let infoJSON = RliosSubscriptionMetadata(headerJSON, text)
            let info = try? JSONDecoder().decode(SubscriptionInfo.self, from: Data(infoJSON.utf8))
            let routing = headers.first { $0.key.caseInsensitiveCompare("routing") == .orderedSame }?.value ?? ""
            var routeError: NSError?
            let route = RliosParseProviderRouteJSON(routing, text, &routeError)
            // Its servers so far: a certificate check the user keeps on stays on.
            let before = db.profiles.filter { $0.group == sub.id.uuidString }.map(\.json).joined(separator: ",")
            RliosSetSplitBalancers(settings.splitBalancers)
            var output = RliosParseSubscription(text, "[" + before + "]", &error)
            if let error { throw error }
            if sub.ignoreFilters != true, !(sub.include ?? "").isEmpty || !(sub.exclude ?? "").isEmpty {
                output = RliosFilterProfiles(output, sub.include ?? "", sub.exclude ?? "", &error)
                if let error { throw error }
            }
            // Removed while it loaded: its servers would be left without a subscription.
            guard db.subscriptions.contains(where: { $0.id == sub.id }) else { return }
            var fresh = StoredProfile.fromParserOutput(output, group: sub.id.uuidString)
            // RawlineMobile's SubscriptionFilters: the first of each server survives; servers this app cannot run go.
            if sub.removeDuplicates == true {
                var seen = Set<String>()
                fresh = fresh.filter { seen.insert($0.link.flatMap { $0.isEmpty ? nil : $0 } ?? $0.json).inserted }
            }
            if sub.removeInvalid == true { fresh = fresh.filter(\.supported) }
            if sub.sortRule == 2 {
                fresh.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            }
            // What was made here and put into this group is no server the provider sent.
            let sent = db.profiles.filter { $0.group == sub.id.uuidString && $0.local != true }
            let own = db.profiles.filter { $0.group == sub.id.uuidString && $0.local == true }
            // A server the provider still lists keeps its id: pins, the selection and test results stay on it.
            // Copies of one server take theirs in order.
            var oldIDs: [String: [UUID]] = [:]
            for p in sent {
                let key = p.link.flatMap { $0.isEmpty ? nil : $0 } ?? p.json
                oldIDs[key, default: []].append(p.id)
            }
            var reused = Set<UUID>()
            var unmatched: [Int] = []
            for i in fresh.indices {
                let key = fresh[i].link.flatMap { $0.isEmpty ? nil : $0 } ?? fresh[i].json
                if let id = oldIDs[key]?.first(where: { !reused.contains($0) }), reused.insert(id).inserted { fresh[i].id = id } else { unmatched.append(i) }
            }
            // One whose link has changed (a new key or address) is known by its name and protocol, when only one
            // server of the subscription had them: route rules that go through it keep going there.
            var byName: [String: [UUID]] = [:]
            for p in sent { byName[p.type + "\n" + p.name, default: []].append(p.id) }
            for i in unmatched {
                if let ids = byName[fresh[i].type + "\n" + fresh[i].name], ids.count == 1, reused.insert(ids[0]).inserted { fresh[i].id = ids[0] }
            }
            // A balancer's servers became one that chooses by itself, or the other way round: the selection and the
            // routing rules that go through them follow.
            var successors: [UUID: UUID] = [:]
            let ruled = RouteProfileStore.shared.ruleServers
            let wanted = sent.filter { !reused.contains($0.id) && ($0.id == db.selected || ruled.contains($0.id)) }
                .sorted { $0.id == db.selected && $1.id != db.selected }
            for old in wanted {
                guard let i = fresh.firstIndex(where: { new in
                    new.type == "urltest" && old.name.hasPrefix(new.name + " · ")
                        || old.type == "urltest" && new.name.hasPrefix(old.name + " · ")
                }) else { continue }
                if reused.contains(fresh[i].id) {
                    successors[old.id] = fresh[i].id
                } else {
                    fresh[i].id = old.id
                    reused.insert(old.id)
                }
            }
            // A relay's server keeps its device id and the settings chosen on this device (rlios.KeepRelaySettings).
            // One whose link and name have both changed is still known by its address.
            var previous: [UUID: StoredProfile] = [:]
            var byAddress: [String: [StoredProfile]] = [:]
            for p in sent where p.native {
                previous[p.id] = p
                let address = RliosRelayAddress(p.json)
                if !address.isEmpty { byAddress[address, default: []].append(p) }
            }
            for i in fresh.indices where fresh[i].native {
                var old = previous[fresh[i].id]
                // Copies at one address are told apart by their names, those of one name by their order.
                if old == nil, let found = byAddress[RliosRelayAddress(fresh[i].json)],
                   let one = found.count == 1 ? found[0] : found.first(where: { $0.name == fresh[i].name && !reused.contains($0.id) }),
                   reused.insert(one.id).inserted {
                    old = one
                    fresh[i].id = one.id
                }
                if let old { fresh[i].json = RliosKeepRelaySettings(fresh[i].json, old.json) }
            }
            // An auto-select group keeps the check for freezing servers switched on here.
            let checked = Set(sent.filter(\.stallCheck).map(\.id))
            for i in fresh.indices where fresh[i].type == "urltest" && checked.contains(fresh[i].id) {
                fresh[i].json = StoredProfile.groupJSON(fresh[i].json, stallCheck: true)
            }
            // Those known to be in a wrong country do not come back until the test below.
            let (fitting, unfit) = ExitCountries.fitting(fresh, sub.countries, keeping: VPNController.runningID(among: db.profiles))
            fresh = fitting
            db.profiles.removeAll { $0.group == sub.id.uuidString }
            db.profiles.append(contentsOf: fresh + own)
            // The selected server, its id kept, stays selected when the provider still lists it.
            var effectiveRoute = route
            if let i = db.subscriptions.firstIndex(where: { $0.id == sub.id }) {
                db.subscriptions[i].updated = Date()
                db.subscriptions[i].info = info
                db.subscriptions[i].lastError = nil
                if !route.isEmpty {
                    effectiveRoute = SubscriptionView.applyGeoURLs(to: route,
                                                                   geoSite: db.subscriptions[i].customGeoSiteURL,
                                                                   geoIP: db.subscriptions[i].customGeoIPURL)
                }
                db.subscriptions[i].route = effectiveRoute.isEmpty ? nil : effectiveRoute
                if let title = info?.title, !title.isEmpty, [URL(string: sub.url)?.host, URL(string: db.subscriptions[i].url)?.host].contains(db.subscriptions[i].name) {
                    db.subscriptions[i].name = title
                }
            }
            persist()
            RouteProfileStore.shared.replaceServers(successors)
            if !successors.isEmpty {
                var migratedLatency = latency
                var migratedExit = exitInfo
                for (old, next) in successors {
                    if let ms = migratedLatency.removeValue(forKey: old), migratedLatency[next] == nil {
                        migratedLatency[next] = ms
                    }
                    if let info = migratedExit.removeValue(forKey: old), migratedExit[next] == nil {
                        migratedExit[next] = info
                    }
                }
                latency = migratedLatency
                exitInfo = migratedExit
                for (old, new) in successors { if let found = services.removeValue(forKey: old) { services[new] = found } }
                saveLatency()
            }
            Self.fetchProviderGeo(effectiveRoute)
            // The tunnel runs under this routing: it takes the new one, as on Android.
            if sub.useRoute != false, (sub.route ?? "") != effectiveRoute, selected?.group == sub.id.uuidString { routeChanges += 1 }
            let count = fresh.count, filtered = await applyCountries(sub.id)
            if !silent {
                switch filtered {
                case .some(0) where unfit == 0: message = String(localized: "\(sub.name): \(count) серверов")
                case .some(let tested):
                    let out = tested + unfit
                    message = String(localized: "\(sub.name): \(count - tested) серверов, по стране убрано \(out)")
                case .none where unfit > 0:
                    message = String(localized: "\(sub.name): по стране убрано \(unfit), остальные серверы тоже не подходят под фильтр, но оставлены")
                case .none: message = String(localized: "\(sub.name): ни один сервер не подходит под фильтр стран, список оставлен")
                }
            }
        } catch {
            // A load the system broke off (the view that started it went away) is no failure of the subscription.
            if error is CancellationError || (error as? URLError)?.code == .cancelled { return }
            if let i = db.subscriptions.firstIndex(where: { $0.id == sub.id }) {
                db.subscriptions[i].lastError = error.localizedDescription
                persist()
            }
            if !silent { message = "\(sub.name): \(error.localizedDescription)" }
        }
    }

    /// The lists a provider's routing takes from its own geo files, in the background: the tunnel reads them from its
    /// next start on, until then it takes the public ones of the same names.
    nonisolated static func fetchProviderGeo(_ route: String) {
        guard !route.isEmpty else { return }
        Task.detached(priority: .utility) {
            var error: NSError?
            RliosFetchProviderGeo(route, &error)
            if let error { NSLog("provider geo: %@", error.localizedDescription) }
        }
    }

    /// The body (at most 64 MB), the response headers and the final URL after redirects.
    nonisolated static func fetch(_ url: URL, hwid: Bool, timeout: Int? = nil, userAgent: String? = nil, insecure: Bool = false) async throws -> (String, [String: String], String) {
        var request = URLRequest(url: url, timeoutInterval: TimeInterval(min(300, max(5, timeout ?? 30))))
        // Panels serving Happ's full Xray JSON otherwise leave out protocols such as Hysteria2.
        let agent = (userAgent ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        request.setValue(agent.isEmpty || agent.contains("\n") ? "Happ/3.0 Rawline-iOS" : agent, forHTTPHeaderField: "User-Agent")
        if hwid {
            let (id, version) = await MainActor.run {
                (UIDevice.current.identifierForVendor?.uuidString ?? "", UIDevice.current.systemVersion)
            }
            var system = utsname()
            uname(&system)
            let model = withUnsafeBytes(of: &system.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            for (name, value) in [("x-hwid", id), ("x-device-os", "iOS"), ("x-ver-os", version), ("x-device-model", model)] where !value.isEmpty {
                request.setValue(value, forHTTPHeaderField: name)
            }
        }
        if insecure, url.scheme?.lowercased() == "https" { return try await fetchUnverified(request, url) }
        let (data, response) = try await LimitedLoad.data(for: request, limit: 64 << 20)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "Rawline", code: http.statusCode,
                          userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        var headers: [String: String] = [:]
        for (key, value) in http.allHeaderFields {
            if let key = key as? String { headers[key] = "\(value)" }
        }
        return (String(decoding: data, as: UTF8.self), headers, http.url?.absoluteString ?? url.absoluteString)
    }

    /// The same request for a subscription whose settings turn the certificate check off: iOS does not let an app skip
    /// it, so the core's client makes this one.
    private nonisolated static func fetchUnverified(_ request: URLRequest, _ url: URL) async throws -> (String, [String: String], String) {
        let headers = String(decoding: try JSONSerialization.data(withJSONObject: request.allHTTPHeaderFields ?? [:]), as: UTF8.self)
        let timeout = Int(request.timeoutInterval)
        let text = try await Task.detached { () throws -> String in
            var error: NSError?
            let text = RliosFetchUnverified(url.absoluteString, headers, timeout, &error)
            if let error { throw error }
            return text
        }.value
        guard let answer = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let status = answer["status"] as? Int else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(status) else {
            throw NSError(domain: "Rawline", code: status, userInfo: [NSLocalizedDescriptionKey: "HTTP \(status)"])
        }
        return (answer["body"] as? String ?? "", answer["headers"] as? [String: String] ?? [:], answer["url"] as? String ?? url.absoluteString)
    }

    func updateSubscription(_ sub: Subscription) {
        guard let i = db.subscriptions.firstIndex(where: { $0.id == sub.id }) else { return }
        db.subscriptions[i] = sub
        persist()
    }

    /// Drag reordering (RawlineMobile's MobileReorder): the dragged item takes the place of the one under it.
    func moveProfile(_ id: UUID, to target: UUID) {
        guard id != target, let from = db.profiles.firstIndex(where: { $0.id == id }),
              let to = db.profiles.firstIndex(where: { $0.id == target }) else { return }
        db.profiles.insert(db.profiles.remove(at: from), at: to)
        saveOrderSoon()
    }

    func moveSubscription(_ id: UUID, to target: UUID) {
        guard id != target, let from = db.subscriptions.firstIndex(where: { $0.id == id }),
              let to = db.subscriptions.firstIndex(where: { $0.id == target }) else { return }
        db.subscriptions.insert(db.subscriptions.remove(at: from), at: to)
        saveOrderSoon()
    }

    /// Saves the order once a drag ends, not on every row it passes.
    func saveOrder() {
        orderSave?.cancel()
        orderSave = nil
        persist()
    }

    /// A drag dropped outside the list never ends in performDrop: its order is saved a moment after
    /// the last move all the same.
    private var orderSave: Task<Void, Never>?

    private func saveOrderSoon() {
        orderSave?.cancel()
        orderSave = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 300_000_000)
            guard !Task.isCancelled else { return }
            self?.saveOrder()
        }
    }

    func removeSubscription(_ sub: Subscription) {
        stopIfRunning(Set(db.profiles.filter { $0.group == sub.id.uuidString }.map(\.id)))
        db.subscriptions.removeAll { $0.id == sub.id }
        db.profiles.removeAll { $0.group == sub.id.uuidString }
        if db.subscriptions.isEmpty { db.defaultGroupHidden = false }
        persist()
    }

    func removeDefaultGroup() {
        guard !db.subscriptions.isEmpty else { return }
        stopIfRunning(Set(db.profiles.filter { $0.group == nil }.map(\.id)))
        db.profiles.removeAll { $0.group == nil }
        db.defaultGroupHidden = true
        persist()
    }

    /// Pings every server in the app process (the tunnel's memory stays untouched).
    func testAll() { test(db.profiles) }

    /// Pings one server (the swipe's test, as on Android).
    func test(_ profile: StoredProfile) { test([profile]) }

    /// One test session at a time, as RawlineMobile's TestSessionClient: a new one replaces the running one
    /// at once, so pressing the test again starts the spinners over instead of being ignored.
    func test(_ profiles: [StoredProfile]) {
        // A server whose session the running tunnel holds is tested through it, unless another password or device
        // makes it a session of its own that would take the tunnel's over.
        let list = profiles.filter { !Self.busy($0, ping: true) }
        guard !list.isEmpty else { return }
        if testing { RliosStopURLTests() }
        testRun += 1
        let run = testRun
        var cleared = latency
        for profile in list { cleared[profile.id] = nil }
        latency = cleared
        pinging = Set(list.map(\.id))
        testing = true
        let callback = URLTestCallback(
            onResult: { [weak self] index, ms in
                guard let self, self.testRun == run, list.indices.contains(index) else { return }
                withAnimation(.easeOut(duration: 0.12)) {
                    self.latency[list[index].id] = ms
                    self.pinging.remove(list[index].id)
                }
                self.saveLatency()
            },
            onDone: { [weak self] in
                guard let self, self.testRun == run else { return }
                self.testing = false
                self.pinging = []
                self.testCallback = nil
                self.saveLatency()
            })
        testCallback = callback
        preparing = true
        let options = settings
        Task {
            // Each server on its own account; a token may be asked for first.
            let json = "[" + (await VPNController.testJSON(list, ping: true)).joined(separator: ",") + "]"
            guard testRun == run, testing else { return }
            preparing = false
            var error: NSError?
            if !RliosURLTest(json, options.json, options.testURL, Int32(min(30, max(1, options.testTimeout)) * 1000), callback, &error) {
                testing = false
                pinging = []
                testCallback = nil
                message = error?.localizedDescription
            }
        }
    }

    /// The test waits for the accounts of its servers and has not reached the core yet.
    private var preparing = false

    /// The same, waiting for the end; false when it was stopped or another test took its place.
    func testAndWait(_ profiles: [StoredProfile]) async -> Bool {
        guard !profiles.isEmpty else { return true }
        test(profiles)
        let run = testRun
        while testing, testRun == run {
            if Task.isCancelled { return false }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }
        return testRun == run && !Task.isCancelled
    }

    /// A test's result in the row, in the exit address's place.
    func show(_ text: String, for id: UUID) { exitInfo[id] = text }

    func serviceMarks(_ id: UUID) -> [ServiceMark] { exitInfo[id]?.hasPrefix("✓") == true ? services[id] ?? [] : [] }

    /// Exit IP and country of one or more servers, measured in the app process.
    func ipTest(_ profiles: [StoredProfile]) {
        for profile in profiles where profile.supported { ipTest(profile) }
    }

    /// Standalone speed test of one or more servers, showing the result in each row.
    func speedTest(_ profiles: [StoredProfile]) {
        let targets = profiles.filter { $0.supported && !Self.busy($0) }
        guard !targets.isEmpty else {
            message = String(localized: "Нет доступных серверов для теста скорости")
            return
        }
        guard extraTestCallback == nil else {
            message = String(localized: "Другой тест уже выполняется")
            return
        }
        for p in targets { exitInfo[p.id] = String(localized: "Тест скорости…") }
        measuring = Set(targets.map(\.id))
        let options = settings.json
        let cb = InlineSpeedCallback(
            onResult: { [weak self] index, download, failure in
                guard let self, targets.indices.contains(index) else { return }
                self.exitInfo[targets[index].id] = failure.isEmpty ? "↓ " + download : "✕ \(failure)"
                self.measuring.remove(targets[index].id)
            },
            onDone: { [weak self] in
                self?.extraTestCallback = nil
                self?.measuring = []
                for p in targets where self?.exitInfo[p.id] == String(localized: "Тест скорости…") {
                    self?.exitInfo[p.id] = nil
                }
            })
        extraTestCallback = cb
        Task.detached { [weak self] in
            let json = "[" + (await VPNController.testJSON(targets)).joined(separator: ",") + "]"
            var error: NSError?
            if !RliosSpeedTest(json, options, false, cb, &error) {
                let err = error?.localizedDescription
                await MainActor.run {
                    self?.measuring = []
                    self?.extraTestCallback = nil
                    for p in targets { self?.exitInfo[p.id] = nil }
                    self?.message = err
                }
            }
        }
    }

    /// Standalone service availability check of one or more servers, showing open/total count in each row.
    func serviceTest(_ profiles: [StoredProfile]) {
        let targets = profiles.filter { $0.supported && !Self.busy($0) }
        guard !targets.isEmpty else {
            message = String(localized: "Нет доступных серверов для проверки сервисов")
            return
        }
        guard extraTestCallback == nil else {
            message = String(localized: "Другой тест уже выполняется")
            return
        }
        let ids = CompoundTest.services.map(\.id)
        for p in targets { exitInfo[p.id] = String(localized: "Проверка сервисов…") }
        let options = settings.json
        let cb = InlineServiceCallback(
            onResult: { [weak self] index, marks, failure in
                guard let self, targets.indices.contains(index) else { return }
                let id = targets[index].id
                self.services[id] = failure.isEmpty ? marks : nil
                self.exitInfo[id] = failure.isEmpty ? "✓ \(marks.filter { $0.open || $0.partly }.count)/\(ids.count)" : "✕ \(failure)"
            },
            onDone: { [weak self] in
                self?.extraTestCallback = nil
                for p in targets where self?.exitInfo[p.id] == String(localized: "Проверка сервисов…") {
                    self?.exitInfo[p.id] = nil
                }
            })
        extraTestCallback = cb
        let idsCSV = ids.joined(separator: ",")
        Task.detached { [weak self] in
            let json = "[" + (await VPNController.testJSON(targets)).joined(separator: ",") + "]"
            var error: NSError?
            if !RliosServiceTestOnly(json, options, idsCSV, cb, &error) {
                let err = error?.localizedDescription
                await MainActor.run {
                    self?.extraTestCallback = nil
                    for p in targets { self?.exitInfo[p.id] = nil }
                    self?.message = err
                }
            }
        }
    }

    /// Exit IP and country of one server, measured in the app process.
    func ipTest(_ profile: StoredProfile) {
        guard ipCallbacks[profile.id] == nil else { return }
        if Self.busy(profile) {
            exitInfo[profile.id] = "✕ сессия этого сервера занята туннелем"
            return
        }
        exitInfo[profile.id] = "…"
        let id = profile.id
        let callback = IPTestCallback(
            onResult: { [weak self] ip, country, err in
                guard let self else { return }
                if !err.isEmpty {
                    self.exitInfo[id] = "✕ \(err)"
                } else {
                    self.exitInfo[id] = [Self.flag(country), ip].filter { !$0.isEmpty }.joined(separator: " ")
                }
            },
            onDone: { [weak self] in
                self?.ipCallbacks[id] = nil
                if self?.exitInfo[id] == "…" { self?.exitInfo[id] = nil }
            })
        ipCallbacks[id] = callback
        let options = settings.json
        // Off the main thread: a native transport takes a while to start, and the screen would stand still.
        Task.detached { [weak self] in
            let server = "[" + (await VPNController.testJSON([profile])).joined() + "]"
            var error: NSError?
            guard !RliosIPTest(server, options, callback, &error) else { return }
            let text = error?.localizedDescription ?? ""
            await MainActor.run {
                self?.ipCallbacks[id] = nil
                self?.exitInfo[id] = "✕ \(text)"
            }
        }
    }

    /// "Проверить текущее соединение": the running connection's ping through the whole tunnel (RawlineMobile's
    /// URL test of the current connection, https://www.google.com/generate_204, "Успешно: N мс" or "н/д"), with
    /// its exit as an IP service sees it (ExitIp: ipwho.is, then ipinfo.io). Shown under the connect button
    /// only, never on a server's row.
    @Published private(set) var currentExit: String?
    private var currentExitTask: Task<Void, Never>?
    private var currentExitReset: Task<Void, Never>?
    /// The connection's exit as last looked up, and when.
    private var currentPlace: String?
    private var currentExitDone: Date?

    private nonisolated static func exit(_ known: String?) async -> String {
        if let known { return known }
        return await lookupExit()
    }

    func checkCurrentConnection() {
        guard currentExitTask == nil else { return }
        currentExitReset?.cancel()
        currentExit = String(localized: "Проверка пинга")
        // Pressed again on its result it pings at once, as on Android. The exit is asked again only after half a
        // minute: a row of taps is then one connection each through the tunnel, not three.
        let known = currentPlace.flatMap { place in currentExitDone.map { Date().timeIntervalSince($0) < 30 } == true ? place : nil }
        let address = settings.testURL.isEmpty ? Self.pingURL : settings.testURL
        currentExitTask = Task { [weak self] in
            async let ping = Self.tunnelPing(address)
            async let exit = Self.exit(known)
            let (latency, place) = await (ping, exit)
            guard let self, !Task.isCancelled else { return }
            let pingText = latency.map { String(localized: "Успешно:\u{00A0}\($0)\u{00A0}мс") } ?? String(localized: "н/д")
            self.currentExit = [pingText, place].filter { !$0.isEmpty }.joined(separator: "\n")
            self.currentExitTask = nil
            if known == nil {
                self.currentPlace = place.isEmpty ? nil : place
                self.currentExitDone = Date()
            }
            // The result stays 5 s, then the line asks again (RawlineMobile clears its ping after a moment).
            self.currentExitReset?.cancel()
            self.currentExitReset = Task { [weak self] in
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard !Task.isCancelled, let self, self.currentExitTask == nil else { return }
                self.currentExit = nil
            }
        }
    }

    nonisolated static let pingURL = "https://www.google.com/generate_204"

    func clearCurrentConnection() {
        currentExitReset?.cancel()
        currentExitReset = nil
        currentExitTask?.cancel()
        currentExitTask = nil
        currentExit = nil
        currentPlace = nil
        currentExitDone = nil
    }

    /// One request through the tunnel on a fresh connection, as the core's URL test times it: connect, TLS and
    /// the answer. Nil when it fails or takes more than 10 s.
    private nonisolated static func tunnelPing(_ address: String) async -> Int? {
        guard let url = URL(string: address) else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 10
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        let start = DispatchTime.now().uptimeNanoseconds
        guard let (_, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { return nil }
        return max(1, Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000))
    }

    private nonisolated static func lookupExit() async -> String {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 10
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        let providers: [(String, String, String)] = [("https://ipwho.is/", "ip", "country_code"), ("https://ipinfo.io/json", "ip", "country")]
        var failure = "нет ответа"
        for (address, ipKey, countryKey) in providers {
            guard let url = URL(string: address) else { continue }
            do {
                let (data, response) = try await session.data(from: url)
                guard (response as? HTTPURLResponse).map({ (200..<300).contains($0.statusCode) }) == true,
                      let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let ip = json[ipKey] as? String, !ip.isEmpty else { continue }
                let country = json[countryKey] as? String ?? ""
                return [flag(country), ip].filter { !$0.isEmpty }.joined(separator: " ")
            } catch {
                failure = error.localizedDescription
            }
        }
        _ = failure
        return ""
    }

    /// The running tunnel holds the session of this server: another one from the app would take it over.
    static func heldByTunnel(_ profile: StoredProfile) -> Bool { throughTunnel(profile) != nil }

    /// It holds the session and the server cannot be tested through it: the password or the device is another one.
    static func busy(_ profile: StoredProfile, ping: Bool = false) -> Bool { throughTunnel(profile, ping: ping) == RliosBusy }

    /// What is tested in place of a server whose session the tunnel holds (rlios.HeldProfile); nil when it holds none.
    static func throughTunnel(_ profile: StoredProfile, ping: Bool = false) -> String? {
        guard let running = VPNController.tunnelProfileJSON else { return nil }
        let json = RliosHeldProfile("[" + ([running] + VPNController.tunnelRouteJSON).joined(separator: ",") + "]", profile.json, shared.settings.apiSecret, ping)
        if json.isEmpty { return nil }
        return VPNController.tunnelUp ? json : RliosBusy
    }

    nonisolated private static func flag(_ country: String) -> String {
        let code = country.uppercased()
        guard code.count == 2 else { return code }
        let flag = code.unicodeScalars.compactMap { UnicodeScalar(127_397 + $0.value) }.map(String.init).joined()
        return "\(flag) \(code)"
    }

    /// Subscriptions older than `maxAge` are refreshed when the app comes to the foreground.
    func autoUpdateSubscriptions() async {
        for sub in db.subscriptions where sub.autoUpdate != false &&
            (sub.updated.map { Date().timeIntervalSince($0) > sub.interval } ?? true) {
            await update(sub, silent: true)
        }
    }

    /// What the user asked for when the app opens (RawlineMobile's sub_update_on_open, sub_ping_on_open); connecting
    /// is the app's (RawlineApp).
    func opened() async {
        if settings.updateOnOpen { await updateAll(silent: true) } else { await autoUpdateSubscriptions() }
        if settings.pingOnOpen { test(db.profiles.filter { $0.group == selected?.group }) }
    }

    /// Forgets the ping and exit-IP results shown on the rows (RawlineMobile's "Clear test results").
    func clearLatency() {
        latency = [:]
        exitInfo = [:]
        saveLatency()
    }

    func clearLatency(for ids: Set<UUID>) {
        for id in ids {
            latency.removeValue(forKey: id)
            exitInfo.removeValue(forKey: id)
        }
        saveLatency()
    }

    func stopTests() {
        if testing, preparing {
            preparing = false
            testRun += 1
            testing = false
            pinging = []
            testCallback = nil
        }
        RliosStopURLTests()
    }

    /// The routing profile in effect has other rules now: a running tunnel reloads, unless it goes by the provider's own.
    func routeProfileChanged() {
        guard let selected else { return }
        let sub = db.subscriptions.first { $0.id.uuidString == selected.group }
        if let sub, sub.route != nil, sub.useRoute != false { return }
        routeChanges += 1
    }

    func saveSettings() {
        guard !settingsUnread else { return }
        do { try settings.save() } catch { message = error.localizedDescription }
    }

    /// Replaces everything at once (restoring a backup).
    func replaceAll(database: ProfileDatabase, settings newSettings: VPNSettings) {
        TurnChoice.replace(db.profiles, with: database.profiles)
        db = database
        settings = newSettings
        saveSettings()
        persist()
    }

    private func persist() {
        guard !unread else { return }
        // A deleted server is no longer the selected one.
        if let selected = db.selected, !db.profiles.contains(where: { $0.id == selected }) { db.selected = nil }
        // The WARP everything went through is gone, with its group or on its own: nothing goes through WARP any more,
        // or no connection would start.
        if !settingsUnread, let warp = settings.warpProfile, !db.profiles.contains(where: { $0.id == warp }) {
            let wasOn = settings.warpAll
            settings.warpProfile = nil
            settings.warpAll = false
            saveSettings()
            if wasOn { routeChanges += 1 }
        }
        do { try db.save() } catch { message = error.localizedDescription }
        objectWillChange.send()
    }
}

/// rlios.URLTestCallback; Go calls it from its own threads.
final class URLTestCallback: NSObject, RliosURLTestCallbackProtocol {
    private let result: @MainActor (Int, Int) -> Void
    private let done: @MainActor () -> Void
    /// The last ping failures (index, reason), kept for the diagnostics report.
    static var lastErrors: [String] = []
    private static let lock = NSLock()

    init(onResult: @escaping @MainActor (Int, Int) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }

    func onResult(_ index: Int32, latencyMs: Int32, err: String?) {
        let i = Int(index), ms = Int(latencyMs)
        if let err, !err.isEmpty {
            Self.lock.lock()
            Self.lastErrors.append("#\(i): \(err)")
            if Self.lastErrors.count > 100 { Self.lastErrors.removeFirst(Self.lastErrors.count - 100) }
            Self.lock.unlock()
        }
        Task { @MainActor in result(i, ms) }
    }

    static func errors() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return lastErrors
    }

    func onDone() {
        Task { @MainActor in done() }
    }
}

/// rlios.IPTestCallback for one profile.
final class IPTestCallback: NSObject, RliosIPTestCallbackProtocol {
    private let result: @MainActor (String, String, String) -> Void
    private let done: @MainActor () -> Void

    init(onResult: @escaping @MainActor (String, String, String) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }

    func onResult(_ index: Int32, ip: String?, countryCode: String?, err: String?) {
        let values = (ip ?? "", countryCode ?? "", err ?? "")
        Task { @MainActor in result(values.0, values.1, values.2) }
    }

    func onDone() {
        Task { @MainActor in done() }
    }
}

private final class InlineSpeedCallback: NSObject, RliosSpeedTestCallbackProtocol {
    private let result: @MainActor (Int, String, String) -> Void
    private let done: @MainActor () -> Void

    init(onResult: @escaping @MainActor (Int, String, String) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }

    func onResult(_ index: Int32, download: String?, upload: String?, latencyMs: Int32, server: String?, err: String?) {
        let (idx, d, e) = (Int(index), download ?? "", err ?? "")
        Task { @MainActor in result(idx, d, e) }
    }

    func onDone() { Task { @MainActor in done() } }
}

private final class InlineServiceCallback: NSObject, RliosServiceTestCallbackProtocol {
    private let result: @MainActor (Int, [ServiceMark], String) -> Void
    private let done: @MainActor () -> Void

    init(onResult: @escaping @MainActor (Int, [ServiceMark], String) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }

    func onResult(_ index: Int32, resultJSON: String?, err: String?) {
        let (marks, failure) = (ServiceMark.list(resultJSON), err ?? "")
        Task { @MainActor in result(Int(index), marks, failure) }
    }

    func onDone() { Task { @MainActor in done() } }
}

extension StoredProfile {
    /// What the profile is shared by: its link, or Rawline's rawline://add form for a server made or changed here.
    var shareLink: String? {
        // The ids this app gave its own installed qWDTT servers stay here.
        let own = type == "qwdtt" ? DeployStore.all().compactMap { $0["deviceId"] }.joined(separator: ",") : ""
        let made = RliosShareLinkWithout(json, own)
        return made.isEmpty ? link : made
    }
}
