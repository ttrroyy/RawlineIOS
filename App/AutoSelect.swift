import SwiftUI

/// The auto-selector's state while it runs (RawlineMobile's group status): which member the urltest group uses
/// now and each member's last probe, from the tunnel's clash API; "Проверить" probes them all at once.
@MainActor
final class AutoSelectModel: ObservableObject {
    struct Member: Identifiable {
        let tag: String
        let name: String
        let delay: Int?
        /// It froze while loading data (the group's stall check).
        var stalled = false
        /// What the group's own selector says of it; it measures no delay the API would show.
        var state: String?
        var id: String { tag }
    }

    @Published var now: String?
    @Published var members: [Member] = []
    @Published var error: String?
    @Published var testing = false
    private var group = ""

    /// Names of the group's members in order: tag "<group>-<i>" is members[i].
    static func names(_ profile: StoredProfile) -> [String] {
        guard let object = try? JSONSerialization.jsonObject(with: Data(profile.json.utf8)) as? [String: Any],
              let members = object["members"] as? [[String: Any]] else { return [] }
        return members.map { ($0["name"] as? String) ?? ($0["server"] as? String) ?? "?" }
    }

    func load(profile: StoredProfile, secret: String, states: [String: String] = [:]) async {
        do {
            let (data, _) = try await URLSession.shared.data(for: CoreAPI.request("/proxies", secret: secret))
            guard let proxies = (try JSONSerialization.jsonObject(with: data) as? [String: Any])?["proxies"] as? [String: [String: Any]],
                  case let groups = proxies.filter({ ["urltest", "auto selector"].contains(($0.value["type"] as? String)?.lowercased() ?? "") }),
                  // The selected server's own group: a routing rule may run one, too.
                  let found = groups.first(where: { ["proxy", "proxy-server"].contains($0.key) }) ?? groups.first else {
                error = String(localized: "Группа автовыбора не запущена")
                return
            }
            let tag = found.key, entry = found.value
            group = tag
            let names = Self.names(profile)
            func name(_ member: String) -> String {
                if let i = member.split(separator: "-").last.flatMap({ Int($0) }), names.indices.contains(i) { return names[i] }
                return member
            }
            now = (entry["now"] as? String).map(name)
            members = ((entry["all"] as? [String]) ?? []).map { member in
                let history = proxies[member]?["history"] as? [[String: Any]]
                let delay = history?.last?["delay"] as? Int
                return Member(tag: member, name: name(member), delay: delay.flatMap { $0 > 0 ? $0 : nil }, stalled: states[member] == "stalled",
                              state: states[member])
            }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    func probe(profile: StoredProfile, secret: String, states: [String: String] = [:]) async {
        guard !group.isEmpty else { return }
        testing = true
        defer { testing = false }
        let path = "/group/\(group)/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000"
        var request = CoreAPI.request(path, secret: secret)
        request.timeoutInterval = 15
        _ = try? await URLSession.shared.data(for: request)
        await load(profile: profile, secret: secret, states: states)
    }
}

struct AutoSelectView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @StateObject private var model = AutoSelectModel()

    var body: some View {
        Form {
            if let error = model.error {
                Section { Text(error).foregroundStyle(.secondary) }.mobileRow()
            }
            if let now = model.now {
                Section("Сейчас используется") { Text(now).font(.headline) }.mobileRow()
            }
            Section {
                ForEach(model.members) { member in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(member.name)
                            if member.stalled {
                                Text("завис при загрузке данных, проверим позже").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if member.stalled {
                            Text("Зависает").foregroundStyle(.orange)
                        } else if let delay = member.delay {
                            Text("\(delay) ms").foregroundStyle(ServerRow.color(delay))
                        } else if ["ok", "degraded", "suspect"].contains(member.state ?? "") {
                            Text("Отвечает").foregroundStyle(ServerRow.color(1))
                        } else if member.state == "dead" {
                            Text("Не отвечает").foregroundStyle(.red)
                        } else {
                            Text("—").foregroundStyle(.secondary)
                        }
                        if member.name == model.now { ChoiceMark(true, size: 18) }
                    }
                }
                Button(model.testing ? "Проверяю…" : "Проверить все сейчас") {
                    guard let profile = store.selected else { return }
                    Task { await model.probe(profile: profile, secret: store.settings.apiSecret, states: vpn.autoSelectStates()) }
                }
                .disabled(model.testing || model.members.isEmpty)
            } header: {
                Text("Серверы группы")
            } footer: {
                Text("Группа проверяет серверы раз в 5 минут, пока туннель передаёт трафик, и переключается, если другой быстрее больше чем на 80 мс.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Автовыбор")
        .toolbar(.visible, for: .navigationBar)
        .task(id: vpn.status) {
            guard vpn.status == .connected, let profile = store.selected else {
                model.error = String(localized: "Подключитесь к группе автовыбора")
                return
            }
            while !Task.isCancelled {
                await model.load(profile: profile, secret: store.settings.apiSecret, states: profile.stallCheck ? vpn.autoSelectStates() : [:])
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }
}
