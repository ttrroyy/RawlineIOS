import RawlineCore
import SwiftUI

/// Route profiles coming from outside: links, files' text, addresses of remote profiles and the ready-made ones
/// (RawlineMobile's RouteImports and RouteRepository). Nothing is added before the user agrees to it.
@MainActor
final class RouteImports: ObservableObject {
    static let shared = RouteImports()

    struct Remote: Decodable, Identifiable, Hashable {
        var url: String
        var name: String
        var id: String { url }
    }

    struct Offer: Identifiable {
        let id = UUID()
        var profile: RouteProfileModel?
        var warnings: [String] = []
        var remote: [Remote] = []
    }

    /// What the parser returns (rlios.ParseRouteShare).
    private struct Parsed: Decodable {
        var profile: RouteProfileModel?
        var warnings: [String]?
        var remote: [Remote]?
        var remote_dns: String?
        var direct_dns: String?
    }

    @Published var offer: Offer?
    /// Remote profiles being fetched now.
    @Published private(set) var updating: Set<UUID> = []

    /// The ready-made collections RawlineMobile and the desktop offer.
    static let collections: [(name: LocalizedStringKey, url: String)] = [
        ("Россия", "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Profile_Russia"),
        ("Иран", "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Profile_Iran"),
        ("Китай", "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Profile_China"),
    ]

    /// A link the usual import hands over: a route profile, not a server.
    nonisolated static func isRouteLink(_ text: String) -> Bool {
        let lower = text.lowercased()
        return ["rawline://", "throne://"].contains { lower.hasPrefix($0 + "route/") || lower.hasPrefix($0 + "remoteroute/") }
            || lower.contains("\"rawline-route-profile\"") || lower.contains("\"throne-route-profile\"")
    }

    static func read(_ text: String) throws -> Offer {
        // This app's own JSON, taken only when every field of it is understood.
        if let profile = RouteProfileStore.parse(text) { return Offer(profile: profile) }
        var servers: [String: String] = [:]
        for server in ProfileStore.shared.db.profiles where RouteServers.fits(server) && servers[server.name] == nil {
            servers[server.name] = server.id.uuidString
        }
        let names = (try? JSONEncoder().encode(servers)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
        var error: NSError?
        let json = RliosParseRouteShare(text, names, &error)
        if let error { throw error }
        let parsed = try JSONDecoder().decode(Parsed.self, from: Data(json.utf8))
        var offer = Offer(profile: parsed.profile, warnings: parsed.warnings ?? [], remote: parsed.remote ?? [])
        if offer.profile?.name.isEmpty == true { offer.profile?.name = String(localized: "Импортированный профиль") }
        offer.profile?.remoteDNS = parsed.remote_dns
        offer.profile?.directDNS = parsed.direct_dns
        return offer
    }

    /// Text the user pasted, scanned or opened: shown first, with what was left out of it.
    func open(_ text: String) async {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        // The menu or the window it was asked from is still closing, and a sheet asked for meanwhile never opens.
        try? await Task.sleep(nanoseconds: 600_000_000)
        guard !text.isEmpty else {
            ProfileStore.shared.message = String(localized: "Буфер обмена пуст")
            return
        }
        do {
            if let url = URL(string: text), url.scheme?.lowercased() == "https", !text.contains("\n") {
                let fetched = try await Self.fetchOrBuiltin(text)
                var found = try Self.read(fetched)
                found.profile?.remoteURL = text
                if found.profile?.name == String(localized: "Импортированный профиль") {
                    found.profile?.name = url.deletingPathExtension().lastPathComponent
                }
                offer = found
            } else {
                offer = try Self.read(text)
            }
        } catch {
            ProfileStore.shared.message = error.localizedDescription
        }
    }

    func add(_ profile: RouteProfileModel) {
        var profile = profile
        profile.id = UUID()
        if profile.remoteURL != nil { profile.updated = Date() }
        let used = Set(RouteProfileStore.shared.profiles.map(\.name))
        if used.contains(profile.name) {
            var n = 2
            while used.contains("\(profile.name) \(n)") { n += 1 }
            profile.name += " \(n)"
        }
        RouteProfileStore.shared.upsert(profile)
        ProfileStore.shared.message = String(localized: "Добавлен маршрутизирующий профиль «\(profile.name)»")
    }

    func add(_ remote: Remote) async throws {
        let offer = try Self.read(try await Self.fetchOrBuiltin(remote.url))
        guard var profile = offer.profile else { throw URLError(.cannotParseResponse) }
        profile.name = remote.name
        profile.remoteURL = remote.url
        add(profile)
    }

    /// The rules of a remote profile anew. What is the user's stays: the name, the id, the rules turned off here.
    @discardableResult
    func update(_ id: UUID) async -> String? {
        let routes = RouteProfileStore.shared
        guard let old = routes.profiles.first(where: { $0.id == id }), let address = old.remoteURL, !updating.contains(id) else { return nil }
        updating.insert(id)
        defer { updating.remove(id) }
        do {
            guard let fresh = try Self.read(try await Self.fetch(address)).profile else { throw URLError(.cannotParseResponse) }
            // Read again: it may have been edited or deleted meanwhile.
            guard var profile = routes.profiles.first(where: { $0.id == id }) else { return nil }
            let before = Self.effect(profile)
            let off = Set(profile.rules.filter(\.disabled).map(\.name))
            profile.rules = fresh.rules.map { rule in
                var rule = rule
                if off.contains(rule.name) { rule.disabled = true }
                return rule
            }
            profile.proxyByDefault = fresh.proxyByDefault
            profile.defaultBlock = fresh.defaultBlock
            profile.updated = Date()
            routes.upsert(profile)
            // The tunnel runs under this profile: it takes the new rules, as after an edit.
            if routes.currentID == id, Self.effect(profile) != before { ProfileStore.shared.routeProfileChanged() }
            return nil
        } catch {
            return "\(old.name): \(error.localizedDescription)"
        }
    }

    /// What of a profile the tunnel sees. Every reading gives the rules new ids, which mean nothing to it.
    private static func effect(_ profile: RouteProfileModel) -> RouteProfileModel {
        var profile = profile
        profile.updated = nil
        for i in profile.rules.indices { profile.rules[i].id = profile.id }
        return profile
    }

    func updateAll() async {
        let remote = RouteProfileStore.shared.profiles.filter { $0.remoteURL != nil }
        guard !remote.isEmpty else {
            ProfileStore.shared.message = String(localized: "Обновлять пока нечего: готовые профили сначала добавьте через «Загрузить готовые профили».")
            return
        }
        var failed: [String] = []
        for profile in remote { if let error = await update(profile.id) { failed.append(error) } }
        ProfileStore.shared.message = failed.isEmpty ? String(localized: "Обновлено профилей: \(remote.count)")
            : String(localized: "Обновлено \(remote.count - failed.count), не удалось \(failed.count):") + "\n" + failed.joined(separator: "\n")
    }

    /// Those whose time has come, when the app opens.
    func autoUpdate() async {
        let hours = ProfileStore.shared.settings.routeUpdateHours
        guard hours > 0 else { return }
        for profile in RouteProfileStore.shared.profiles where profile.remoteURL != nil && profile.autoUpdate != false {
            if let updated = profile.updated, Date().timeIntervalSince(updated) < TimeInterval(hours) * 3600 { continue }
            await update(profile.id)
        }
    }

    /// A ready-made profile to add: the newest copy, or the app's own when no mirror answers.
    private static func fetchOrBuiltin(_ address: String) async throws -> String {
        do {
            return try await fetch(address)
        } catch {
            let builtin = RliosBuiltinRouteProfile(address)
            guard !builtin.isEmpty else { throw error }
            return builtin
        }
    }

    /// The first answer of the mirrors of raw.githubusercontent.com. The chosen one starts first and every next one
    /// joins shortly after, so one that is blocked and silent holds nothing up.
    static func fetch(_ address: String) async throws -> String {
        var candidates: [String] = []
        for mirror in [ProfileStore.shared.settings.ruleSetMirror, 4, 1, 2, 5, 0, 3] {
            let link = RliosMirrorLink(address, mirror)
            if !candidates.contains(link) { candidates.append(link) }
        }
        return try await withThrowingTaskGroup(of: Result<String, Error>.self) { group in
            for (index, candidate) in candidates.enumerated() {
                group.addTask {
                    try await Task.sleep(nanoseconds: UInt64(index) * 1_200_000_000)
                    do { return .success(try await download(candidate)) } catch { return .failure(error) }
                }
            }
            var failure: Error = URLError(.cannotLoadFromNetwork)
            while let result = try await group.next() {
                switch result {
                case .success(let text):
                    group.cancelAll()
                    return text
                case .failure(let error): failure = error
                }
            }
            throw failure
        }
    }

    private nonisolated static func download(_ address: String) async throws -> String {
        guard let url = URL(string: address), url.scheme?.lowercased() == "https" else { throw URLError(.unsupportedURL) }
        let (data, response) = try await LimitedLoad.data(for: URLRequest(url: url, timeoutInterval: 12), limit: 2 << 20)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "Rawline", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return String(decoding: data, as: UTF8.self)
    }

    /// The profile as a link the phone and desktop apps open.
    static func link(_ profile: RouteProfileModel) -> String? {
        guard let object = profile.coreObject, let data = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        var names: [String: String] = [:]
        for server in ProfileStore.shared.db.profiles { names[server.id.uuidString] = server.name }
        let servers = (try? JSONEncoder().encode(names)).map { String(decoding: $0, as: UTF8.self) } ?? "{}"
        var error: NSError?
        let link = RliosRouteShareLink(String(decoding: data, as: UTF8.self), servers, &error)
        return error == nil && !link.isEmpty ? link : nil
    }
}

/// What is about to be imported: the profile with its warnings, or a list of remote profiles to choose from.
struct RouteOfferView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    let offer: RouteImports.Offer
    @State private var busy: String?
    @State private var added: Set<String> = []
    @State private var failure: String?

    var body: some View {
        FittedSheet {
            VStack(alignment: .leading, spacing: 10) {
                Text(offer.profile == nil ? "Готовые профили" : "Импорт маршрутизирующего профиля")
                    .font(.geologica(20, .bold)).padding(.horizontal, 6).padding(.top, 28)
                if let profile = offer.profile {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(profile.name).font(.geologica(17, .bold))
                        Text("Правил: \(profile.rules.count) · остальное: \(RouteProfileEditor.actionTitle(profile.defaultOutbound))")
                            .font(.geologica(13)).foregroundStyle(palette.muted)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(14).glass()
                    if !offer.warnings.isEmpty {
                        Text(offer.warnings.joined(separator: "\n")).font(.geologica(13)).foregroundStyle(palette.muted).padding(.horizontal, 6)
                    }
                    Button("Добавить") { RouteImports.shared.add(profile); dismiss() }.buttonStyle(SheetRowStyle())
                }
                ForEach(offer.remote) { remote in
                    Button { add(remote) } label: {
                        HStack {
                            Text(remote.name).multilineTextAlignment(.leading)
                            Spacer()
                            if busy == remote.url { ProgressView() } else { Image(systemName: added.contains(remote.url) ? "checkmark" : "plus") }
                        }
                    }
                    .buttonStyle(SheetRowStyle())
                    .disabled(busy != nil || added.contains(remote.url))
                }
                if let failure { Text(failure).font(.geologica(13)).foregroundStyle(palette.bad).padding(.horizontal, 6) }
            }
            .padding(.horizontal, 14).padding(.bottom, 20)
        }
    }

    private func add(_ remote: RouteImports.Remote) {
        busy = remote.url
        failure = nil
        Task {
            do {
                try await RouteImports.shared.add(remote)
                added.insert(remote.url)
            } catch { failure = error.localizedDescription }
            busy = nil
        }
    }
}
