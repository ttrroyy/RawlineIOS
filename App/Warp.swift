import RawlineCore
import SwiftUI

/// WARP identities of their own (RawlineMobile's WarpProfiles): ordinary WireGuard and MASQUE profiles, for chains
/// and as the target of routing rules.
enum WarpProfiles {
    static let modes: [(id: String, title: String)] = [("wireguard", "WARP WireGuard"), ("amnezia", "WARP AmneziaWG"), ("masque", "WARP MASQUE")]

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
        profile.type == "masque" ? "MASQUE" : profile.json.contains("\"amnezia_wg\"") || profile.json.contains("\"jc\"") ? "AmneziaWG" : "WireGuard"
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

/// RawlineMobile's «Отдельные WARP»: makes one (its name, mode, group and, if wanted, the chain through a server) and
/// lists those there are.
struct WarpView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var name = ""
    @State private var mode = "wireguard"
    @State private var group = ""
    @State private var chained = false
    @State private var server: UUID?
    @State private var editing: EditorTarget?
    @State private var finding: StoredProfile?

    private var warps: [StoredProfile] { store.db.profiles.filter(WarpProfiles.isWarp) }

    /// A chain's first hop: an ordinary server, not a chain or an auto selector.
    private var servers: [StoredProfile] {
        store.db.profiles.filter { $0.supported && !$0.isGroup && $0.type != "fullconfig" }
    }

    var body: some View {
        let list = warps
        Form {
            Section {
                Toggle("Весь трафик через WARP", isOn: $store.settings.warpAll).disabled(list.isEmpty && !store.settings.warpAll)
                if store.settings.warpAll {
                    ChoiceRow("Профиль WARP", selection: $store.settings.warpProfile,
                              options: list.map { (Text(verbatim: $0.name + " · " + WarpProfiles.modeName($0)), Optional($0.id)) }, fallback: Text("Выбрать"))
                }
            } footer: {
                Text(list.isEmpty ? "Сначала создайте WARP ниже."
                     : "Сайты видят адрес Cloudflare: трафик идёт через выбранный сервер, а после него через WARP. Правило маршрутизации «В обход WARP» отправляет соединения через сервер без WARP. Применяется при следующем подключении.")
            }.mobileRow()
            Section {
                TextField(WarpProfiles.nextName(list.map(\.name)), text: $name)
                Picker("Вид WARP", selection: $mode) {
                    ForEach(WarpProfiles.modes, id: \.id) { Text(verbatim: $0.title).tag($0.id) }
                }
                Picker("Группа", selection: $group) {
                    Text("Список серверов").tag("")
                    ForEach(store.db.subscriptions) { Text(verbatim: $0.name).tag($0.id.uuidString) }
                }
                Toggle("Сразу собрать цепочку через сервер", isOn: $chained)
                if chained {
                    NavigationLink {
                        WarpServerPicker(servers: servers, choice: $server)
                    } label: {
                        LabeledContent("Сервер", value: servers.first { $0.id == server }?.name ?? String(localized: "Выбрать"))
                    }
                }
                Button {
                    let title = name.trimmingCharacters(in: .whitespaces)
                    let request = (title.isEmpty ? WarpProfiles.nextName(list.map(\.name)) : title, mode, group, chained ? server : nil)
                    Task {
                        if await store.addWarp(name: request.0, mode: request.1, group: request.2, through: request.3) { name = "" }
                    }
                } label: {
                    HStack {
                        Text("Создать WARP")
                        Spacer()
                        if store.registeringWarp { ProgressView() }
                    }
                }
                .disabled(store.registeringWarp || (chained && !servers.contains { $0.id == server }))
            } header: {
                Text("Новый WARP")
            } footer: {
                Text("Своя регистрация в Cloudflare. Появится в выбранной группе как обычный профиль для цепочек и правил маршрутизации. Можно выбрать и подписку: при её обновлении WARP останется в группе.")
            }.mobileRow()
            if !list.isEmpty {
                Section {
                    ForEach(list) { profile in
                        Button { editing = EditorTarget(profile: profile) } label: {
                            HStack(spacing: 12) {
                                WarpMark(size: 18)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: profile.name)
                                    Text(verbatim: details(profile)).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right").font(.system(size: 13)).foregroundStyle(.secondary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .swipeActions(edge: .leading) {
                            Button { finding = profile } label: { Label("Найти адрес WARP", systemImage: "magnifyingglass") }.tint(.blue)
                        }
                        .contextMenu {
                            Button { finding = profile } label: { Label("Найти адрес WARP", systemImage: "magnifyingglass") }
                        }
                    }
                    .onDelete { store.delete(at: $0, in: list) }
                } header: { Text("Отдельные WARP") } footer: {
                    Text("WARP не подключается в вашей сети? Удержите его и нажмите «Найти адрес WARP».")
                }.mobileRow()
            }
        }
        .mobileForm()
        .navigationTitle("Cloudflare WARP")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: store.settings.warpAll) { on in
            if on, GlobalWarp.profile(store.settings.warpProfile, in: store.db.profiles) == nil { store.settings.warpProfile = list.first?.id }
        }
        .onChange(of: store.settings) { _ in store.saveSettings() }
        .sheet(item: $finding) { WarpFinderView(profile: $0).environmentObject(store).mobileThemed() }
        .sheet(item: $editing) { target in ProfileEditorView(original: target.profile).environmentObject(store).mobileThemed() }
    }

    private func details(_ profile: StoredProfile) -> String {
        let place = store.db.subscriptions.first { $0.id.uuidString == profile.group }?.name ?? String(localized: "Список серверов")
        return WarpProfiles.modeName(profile) + " · " + place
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
                            if choice == profile.id { Image(systemName: "checkmark") }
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
