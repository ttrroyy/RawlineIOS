import RawlineCore
import SwiftUI

/// One rule of a route profile: rlios.RouteRule (RawlineMobile's RouteRule, the fields sing-box can do on iOS).
struct RouteRuleModel: Codable, Identifiable, Hashable {
    var id = UUID()
    var name = ""
    /// "proxy", "direct" or "block".
    var action = "direct"
    var disabled = false
    var domain: [String] = []
    var domainSuffix: [String] = []
    var domainKeyword: [String] = []
    var domainRegex: [String] = []
    var ipCIDR: [String] = []
    var ipIsPrivate = false
    var ruleSet: [String] = []
    var port: [String] = []
    var network = ""
    var proto: [String] = []
    var invert = false

    enum CodingKeys: String, CodingKey {
        case id, name, action, disabled, domain, invert, network, port
        case domainSuffix = "domain_suffix", domainKeyword = "domain_keyword", domainRegex = "domain_regex"
        case ipCIDR = "ip_cidr", ipIsPrivate = "ip_is_private", ruleSet = "rule_set", proto = "protocol"
    }

    init() {}

    init(name: String) { self.name = name }

    /// Matches every connection: no condition set (RawlineMobile's "Без условий" question).
    var hasNoConditions: Bool {
        domain.isEmpty && domainSuffix.isEmpty && domainKeyword.isEmpty && domainRegex.isEmpty && ipCIDR.isEmpty &&
            ruleSet.isEmpty && port.isEmpty && proto.isEmpty && network.isEmpty && !ipIsPrivate
    }

    /// RouteTexts.ruleConditions: "suffix: google.com +2 · ip: 10.0.0.0/8 · инвертировано".
    var conditions: String {
        var parts: [String] = []
        func list(_ label: String, _ values: [String]) {
            let items = values.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard let first = items.first else { return }
            parts.append(label + ": " + first + (items.count > 1 ? " +\(items.count - 1)" : ""))
        }
        list("suffix", domainSuffix)
        list("domain", domain)
        list("keyword", domainKeyword)
        list("regex", domainRegex)
        list("rule-set", ruleSet)
        list("ip", ipCIDR)
        if ipIsPrivate { parts.append(String(localized: "частный IP")) }
        list("port", port.filter { !$0.contains(":") })
        list("port range", port.filter { $0.contains(":") })
        if !proto.isEmpty { parts.append("protocol: " + proto.joined(separator: ",")) }
        if !network.isEmpty { parts.append("network: " + network) }
        if parts.isEmpty { parts.append(String(localized: "все соединения")) }
        if invert { parts.append(String(localized: "инвертировано")) }
        return parts.joined(separator: " · ")
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decode(UUID.self, forKey: .id)) ?? UUID()
        name = (try? c.decode(String.self, forKey: .name)) ?? ""
        action = (try? c.decode(String.self, forKey: .action)) ?? "direct"
        disabled = (try? c.decode(Bool.self, forKey: .disabled)) ?? false
        domain = (try? c.decode([String].self, forKey: .domain)) ?? []
        domainSuffix = (try? c.decode([String].self, forKey: .domainSuffix)) ?? []
        domainKeyword = (try? c.decode([String].self, forKey: .domainKeyword)) ?? []
        domainRegex = (try? c.decode([String].self, forKey: .domainRegex)) ?? []
        ipCIDR = (try? c.decode([String].self, forKey: .ipCIDR)) ?? []
        ipIsPrivate = (try? c.decode(Bool.self, forKey: .ipIsPrivate)) ?? false
        ruleSet = (try? c.decode([String].self, forKey: .ruleSet)) ?? []
        port = (try? c.decode([String].self, forKey: .port)) ?? []
        network = (try? c.decode(String.self, forKey: .network)) ?? ""
        proto = (try? c.decode([String].self, forKey: .proto)) ?? []
        invert = (try? c.decode(Bool.self, forKey: .invert)) ?? false
    }

    /// What the rule matches, for its row.
    var summary: String {
        var parts: [String] = []
        let lists: [(String, [String])] = [("", domain), ("*.", domainSuffix), ("~", domainKeyword), ("re:", domainRegex),
                                           ("", ipCIDR), ("", ruleSet), ("port ", port), ("", proto)]
        for (prefix, values) in lists where !values.isEmpty {
            parts.append(values.prefix(3).map { prefix + $0 }.joined(separator: ", ") + (values.count > 3 ? " +\(values.count - 3)" : ""))
        }
        if ipIsPrivate { parts.append(String(localized: "частные адреса")) }
        if !network.isEmpty { parts.append(network.uppercased()) }
        if parts.isEmpty { return String(localized: "без условий") }
        return (invert ? "НЕ " : "") + parts.joined(separator: " · ")
    }
}

/// A route profile (RawlineMobile's RouteProfile): ordered rules and where the rest goes.
struct RouteProfileModel: Codable, Identifiable, Hashable {
    var id = UUID()
    var name = ""
    /// The route's final: through the server (true) or direct.
    var proxyByDefault = true
    /// The default outbound "block" (RawlineMobile's chip): what no rule matched is refused.
    var defaultBlock: Bool?
    var rules: [RouteRuleModel] = []

    enum CodingKeys: String, CodingKey { case id, name, rules, proxyByDefault = "global_proxy", defaultBlock = "default_block" }

    /// RawlineMobile's default outbound chips: proxy, direct or block.
    var defaultOutbound: String {
        get { defaultBlock == true ? "block" : proxyByDefault ? "proxy" : "direct" }
        set {
            defaultBlock = newValue == "block" ? true : nil
            proxyByDefault = newValue != "direct"
        }
    }

    /// rlios.ProviderRoute, what VPNSettings.route_profile takes.
    var coreObject: Any? {
        guard let data = try? JSONEncoder().encode(self) else { return nil }
        return try? JSONSerialization.jsonObject(with: data)
    }
}

/// The route profiles and which one is current; nil current is the Default profile (only the shared rules).
@MainActor
final class RouteProfileStore: ObservableObject {
    static let shared = RouteProfileStore()

    private struct File: Codable {
        var profiles: [RouteProfileModel] = []
        var current: UUID?
    }

    @Published var profiles: [RouteProfileModel] = [] { didSet { save() } }
    @Published var currentID: UUID? { didSet { save() } }

    private static var url: URL { AppGroup.container.appendingPathComponent("route-profiles.json") }

    private init() {
        if let data = try? Data(contentsOf: Self.url), let file = try? JSONDecoder().decode(File.self, from: data) {
            profiles = file.profiles
            currentID = file.profiles.contains { $0.id == file.current } ? file.current : nil
        }
    }

    var current: RouteProfileModel? { profiles.first { $0.id == currentID } }
    var currentName: String { current?.name ?? String(localized: "По умолчанию") }

    private func save() {
        guard let data = try? JSONEncoder().encode(File(profiles: profiles, current: currentID)) else { return }
        try? data.write(to: Self.url, options: .atomic)
    }

    func upsert(_ profile: RouteProfileModel) {
        if let i = profiles.firstIndex(where: { $0.id == profile.id }) { profiles[i] = profile } else { profiles.append(profile) }
    }

    /// Holding one profile and passing another: it takes that one's place (RawlineMobile's RouteManager.saveOrder).
    func move(_ id: UUID, to target: UUID) {
        guard let from = profiles.firstIndex(where: { $0.id == id }), let to = profiles.firstIndex(where: { $0.id == target }) else { return }
        profiles.move(fromOffsets: IndexSet(integer: from), toOffset: to > from ? to + 1 : to)
    }

    func delete(_ profile: RouteProfileModel) {
        profiles.removeAll { $0.id == profile.id }
        if currentID == profile.id { currentID = nil }
    }

    /// The profile as JSON text to share (the same object the core takes).
    static func export(_ profile: RouteProfileModel) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(profile)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }

    /// A shared profile whose every field means what it says: each key of the text is one the profile has, and
    /// reads back the same after decoding (a wrong type or an unknown condition is refused, not dropped).
    private static func strictProfile(_ data: Data, _ raw: [String: Any]) -> RouteProfileModel? {
        let profileKeys: Set<String> = ["id", "name", "rules", "global_proxy", "default_block"]
        guard raw.keys.allSatisfy(profileKeys.contains),
              var profile = try? JSONDecoder().decode(RouteProfileModel.self, from: data),
              let back = (try? JSONEncoder().encode(profile)).flatMap({ try? JSONSerialization.jsonObject(with: $0) }) as? [String: Any]
        else { return nil }
        func same(_ a: Any?, _ b: Any?) -> Bool {
            guard let a, let b else { return false }
            return (a as AnyObject).isEqual(b)
        }
        for key in ["name", "global_proxy", "default_block"] where raw[key] != nil {
            guard same(raw[key], back[key]) else { return nil }
        }
        let rawRules = raw["rules"] as? [[String: Any]] ?? []
        let backRules = back["rules"] as? [[String: Any]] ?? []
        guard (raw["rules"] == nil || raw["rules"] is [[String: Any]]), rawRules.count == backRules.count else { return nil }
        for (rule, decoded) in zip(rawRules, backRules) {
            guard ["direct", "proxy", "block"].contains(rule["action"] as? String ?? "") else { return nil }
            for (key, value) in rule where key != "id" {
                guard same(value, decoded[key]) else { return nil }
            }
        }
        guard !profile.rules.isEmpty || !profile.name.isEmpty else { return nil }
        profile.id = UUID()
        for i in profile.rules.indices { profile.rules[i].id = UUID() }
        return profile
    }

    /// A shared profile, or a sing-box "route" object / rules array: the rules sing-box can express here.
    static func parse(_ text: String) -> RouteProfileModel? {
        let data = Data(text.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        guard let object = try? JSONSerialization.jsonObject(with: data) else { return nil }
        if let dict = object as? [String: Any], dict["global_proxy"] != nil || dict["default_block"] != nil {
            // A shared profile: taken only as it is. The decoder forgives what is stored on the device (an
            // older version's profile keeps loading); an import must not quietly lose a condition or an action.
            return strictProfile(data, dict)
        }
        var rules: [[String: Any]] = []
        var final = "proxy"
        if let array = object as? [[String: Any]] { rules = array }
        if let dict = object as? [String: Any] {
            let route = dict["route"] as? [String: Any] ?? dict
            rules = route["rules"] as? [[String: Any]] ?? []
            final = route["final"] as? String ?? "proxy"
            guard ["direct", "proxy"].contains(final) else { return nil }
        }
        var profile = RouteProfileModel(name: String(localized: "Импорт"), proxyByDefault: final != "direct")
        let keys: Set<String> = ["type", "name", "action", "outbound", "domain", "domain_suffix", "domain_keyword",
                                 "domain_regex", "ip_cidr", "rule_set", "port", "port_range",
                                 "protocol", "network", "ip_is_private", "invert"]
        // Do not turn an unsupported predicate (for example source_ip_cidr or
        // a logical rule) into a broader rule with the same action.
        for raw in rules {
            guard raw.keys.allSatisfy(keys.contains),
                  (raw["type"] as? String ?? "default") == "default" else { return nil }
            var rule = RouteRuleModel()
            rule.name = raw["name"] as? String ?? ""
            func list(_ key: String) -> [String] {
                if let s = raw[key] as? String { return [s] }
                return (raw[key] as? [Any])?.map { "\($0)" } ?? []
            }
            rule.domain = list("domain")
            rule.domainSuffix = list("domain_suffix")
            rule.domainKeyword = list("domain_keyword")
            rule.domainRegex = list("domain_regex")
            rule.ipCIDR = list("ip_cidr")
            rule.ruleSet = list("rule_set")
            rule.port = list("port") + list("port_range")
            rule.proto = list("protocol")
            let networks = Set(list("network"))
            guard networks.isSubset(of: ["tcp", "udp"]) else { return nil }
            rule.network = networks.count == 1 ? networks.first ?? "" : ""
            rule.ipIsPrivate = raw["ip_is_private"] as? Bool ?? false
            rule.invert = raw["invert"] as? Bool ?? false
            let action = raw["action"] as? String ?? "route"
            let outbound = (raw["outbound"] as? String ?? "").lowercased()
            if action == "reject" || (action == "route" && outbound == "block") { rule.action = "block" }
            else if action == "route", ["direct", "bypass", "proxy"].contains(outbound) {
                rule.action = outbound == "direct" || outbound == "bypass" ? "direct" : "proxy"
            } else { return nil }
            guard !rule.hasNoConditions else { return nil }
            profile.rules.append(rule)
        }
        return profile.rules.isEmpty ? nil : profile
    }
}

// MARK: screens

/// The route profile list on the routing screen: Default plus the user's, the current one checked.
struct RouteProfilesSection: View {
    @ObservedObject var routes = RouteProfileStore.shared
    @EnvironmentObject private var store: ProfileStore
    @State private var editing: RouteProfileModel?

    var body: some View {
        Section {
            Button { routes.currentID = nil } label: {
                HStack {
                    VStack(alignment: .leading) {
                        Text("По умолчанию")
                        Text("Только общие правила ниже").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if routes.currentID == nil { Image(systemName: "checkmark") }
                }
            }
            ForEach(routes.profiles) { profile in
                Button { routes.currentID = profile.id } label: {
                    HStack {
                        VStack(alignment: .leading) {
                            Text(profile.name.isEmpty ? String(localized: "Без названия") : profile.name)
                            Text("Правила (\(profile.rules.count)) · по умолчанию \(profile.defaultOutbound)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if routes.currentID == profile.id { Image(systemName: "checkmark") }
                    }
                }
                .swipeActions {
                    Button(role: .destructive) { routes.delete(profile) } label: { Label("Удалить", systemImage: "trash") }
                    Button { editing = profile } label: { Label("Изменить", systemImage: "pencil") }
                }
                .contextMenu {
                    Button { editing = profile } label: { Label("Изменить", systemImage: "pencil") }
                    Button {
                        var copy = profile
                        copy.id = UUID()
                        copy.name += String(localized: " (копия)")
                        routes.upsert(copy)
                    } label: { Label("Дублировать", systemImage: "plus.square.on.square") }
                    Button { UIPasteboard.general.string = RouteProfileStore.export(profile) } label: { Label("Копировать JSON", systemImage: "doc.on.doc") }
                    Button(role: .destructive) { routes.delete(profile) } label: { Label("Удалить", systemImage: "trash") }
                }
            }
            Button { editing = RouteProfileModel(name: String(localized: "Новый профиль")) } label: { Label("Новый профиль", systemImage: "plus") }
            Button {
                if let profile = RouteProfileStore.parse(UIPasteboard.general.string ?? "") {
                    routes.upsert(profile)
                    store.message = String(localized: "Профиль «\(profile.name)» добавлен: правил \(profile.rules.count)")
                } else {
                    store.message = String(localized: "В буфере нет поддерживаемого профиля маршрутизации")
                }
            } label: { Label("Импорт из буфера (JSON)", systemImage: "doc.on.clipboard") }
            NavigationLink { RouteTesterView() } label: { Label("Проверка маршрута", systemImage: "point.topleft.down.to.point.bottomright.curvepath") }
        } header: {
            Text("Профиль маршрутизации")
        } footer: {
            Text("Правила профиля идут после общих. Маршрутизация, которую задаёт провайдер подписки, заменяет профиль, пока работает её сервер (её можно выключить в настройках подписки). Новый профиль применяется при следующем подключении.")
        }
        .mobileRow()
        .sheet(item: $editing) { profile in
            NavigationStack { RouteProfileEditor(profile: profile) }.mobileThemed()
        }
    }
}

/// RawlineMobile's RouteProfileActivity: the name and default outbound on top, then "Правила (N)" — each rule
/// with its handle, name, effect in its colour, conditions and an on/off switch — and "Добавить правило" below.
/// A rule is moved by holding it, removed by swiping it (with Отменить), opened by tapping it.
struct RouteProfileEditor: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var store: ProfileStore
    @State var profile: RouteProfileModel
    @State private var original: RouteProfileModel?
    @State private var editingRule: RouteRuleModel?
    @State private var removed: (index: Int, rule: RouteRuleModel)?
    @State private var unsavedPrompt = false
    @State private var emptyName = false

    var body: some View {
        Form {
            Section {
                TextField("Имя", text: $profile.name)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Исходящий по умолчанию").font(.footnote).foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        ForEach(["proxy", "direct", "block"], id: \.self) { tag in
                            RouteChip(title: tag, selected: profile.defaultOutbound == tag) { profile.defaultOutbound = tag }
                        }
                    }
                }
                .padding(.vertical, 4)
            }.mobileRow()
            Section {
                ForEach($profile.rules) { $rule in
                    RouteRuleRow(rule: $rule) { editingRule = rule }
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) { remove(rule) } label: { Label("Удалить", systemImage: "trash") }
                        }
                }
                .onMove { profile.rules.move(fromOffsets: $0, toOffset: $1) }
                Button { editingRule = RouteRuleModel(name: Self.nextRuleName(profile.rules)) } label: {
                    Label("Добавить правило", systemImage: "plus")
                }
            } header: {
                Text("Правила (\(profile.rules.count))")
            } footer: {
                Text("Срабатывает первое подходящее правило сверху. Удерживайте правило, чтобы перетащить его; смахните, чтобы удалить.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Маршрутный профиль")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) { undoBar }
        .onAppear { if original == nil { original = profile } }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button { close() } label: { Image(systemName: "xmark") }.accessibilityLabel("Закрыть")
            }
            ToolbarItem(placement: .confirmationAction) { Button("Сохранить") { save() } }
        }
        .confirmationDialog("Сохранить изменения?", isPresented: $unsavedPrompt, titleVisibility: .visible) {
            Button("Сохранить") { save() }
            Button("Не сохранять", role: .destructive) { dismiss() }
            Button("Отмена", role: .cancel) {}
        }
        .alert("Нельзя создать маршрутный профиль с пустым именем", isPresented: $emptyName) { Button("OK", role: .cancel) {} }
        .interactiveDismissDisabled(profile != original)
        .sheet(item: $editingRule) { rule in
            NavigationStack {
                RouteRuleEditor(rule: rule, isNew: !profile.rules.contains { $0.id == rule.id }) { saved in
                    if let i = profile.rules.firstIndex(where: { $0.id == saved.id }) { profile.rules[i] = saved } else { profile.rules.append(saved) }
                } delete: { gone in
                    remove(gone)
                }
            }
            .mobileThemed()
        }
    }

    @ViewBuilder private var undoBar: some View {
        if let removed {
            HStack {
                Text("Правило «\(removed.rule.name)» удалено").lineLimit(1)
                Spacer()
                Button("Отменить") {
                    profile.rules.insert(removed.rule, at: min(removed.index, profile.rules.count))
                    self.removed = nil
                }.bold()
            }
            .padding(14)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
            .padding(.horizontal, 12)
            .padding(.bottom, 6)
            .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }

    private func remove(_ rule: RouteRuleModel) {
        guard let i = profile.rules.firstIndex(where: { $0.id == rule.id }) else { return }
        withAnimation { removed = (i, profile.rules.remove(at: i)) }
        let id = rule.id
        Task {
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            if removed?.rule.id == id { withAnimation { removed = nil } }
        }
    }

    private func close() {
        if profile != original { unsavedPrompt = true } else { dismiss() }
    }

    private func save() {
        profile.name = profile.name.trimmingCharacters(in: .whitespaces)
        guard !profile.name.isEmpty else { emptyName = true; return }
        let changed = profile != original
        RouteProfileStore.shared.upsert(profile)
        // RawlineMobile's RouteFragment (D15): the profile in effect, edited, reloads a running tunnel.
        if changed, RouteProfileStore.shared.currentID == profile.id, vpn.isActive, let selected = store.selected, selected.supported {
            let providerRoute = store.db.subscriptions.first { $0.id.uuidString == selected.group }
                .map { $0.route != nil && $0.useRoute != false } ?? false
            if !providerRoute {
                store.message = String(localized: "Маршрутизирующий профиль обновлён: переподключение")
                Task { await vpn.switchTo(profile: selected, settings: store.settings) }
            }
        }
        dismiss()
    }

    /// RouteProfileActivity.nextRuleName: rule_N after the highest N in use.
    static func nextRuleName(_ rules: [RouteRuleModel]) -> String {
        let used = Set(rules.map(\.name))
        var n = rules.compactMap { r -> Int? in
            guard r.name.hasPrefix("rule_") else { return nil }
            return Int(r.name.dropFirst(5))
        }.max() ?? 0
        repeat { n += 1 } while used.contains("rule_\(n)")
        return "rule_\(n)"
    }

    static func actionTitle(_ action: String) -> String {
        switch action {
        case "proxy": return String(localized: "Через сервер")
        case "block": return String(localized: "Блокировать")
        default: return String(localized: "Напрямую")
        }
    }

    /// RawlineMobile's color_route_* (day / night).
    static func color(_ action: String) -> Color {
        Color(UIColor { traits in
            let night = traits.userInterfaceStyle == .dark
            switch action {
            case "proxy": return night ? UIColor(rgb: 0x42A5F5) : UIColor(rgb: 0x1E88E5)
            case "block": return night ? UIColor(rgb: 0xEF5350) : UIColor(rgb: 0xE53935)
            default: return night ? UIColor(rgb: 0x66BB6A) : UIColor(rgb: 0x43A047)
            }
        })
    }

    /// RouteTexts.ruleAction: "route → direct", "route → proxy", "reject".
    static func effect(_ action: String) -> String {
        action == "block" ? "reject" : "route → " + action
    }
}

/// One choice chip (RawlineMobile's Widget.SagerNet.Chip.Choice).
struct RouteChip: View {
    let title: String
    let selected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(selected ? .semibold : .regular))
                .padding(.horizontal, 14).padding(.vertical, 7)
                .background(Capsule().fill(selected ? Color.accentColor.opacity(0.22) : Color.secondary.opacity(0.12)))
                .overlay(Capsule().stroke(selected ? Color.accentColor : Color.secondary.opacity(0.35), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// layout_route_rule_item: handle, name, effect, conditions, "Выключено: …" and the switch.
struct RouteRuleRow: View {
    @Binding var rule: RouteRuleModel
    let open: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "line.3.horizontal").foregroundStyle(.secondary).accessibilityLabel("Перетащите для изменения порядка")
            Button(action: open) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(rule.name.isEmpty ? RouteProfileEditor.actionTitle(rule.action) : rule.name).bold().lineLimit(1)
                        Spacer(minLength: 4)
                        Text(RouteProfileEditor.effect(rule.action)).font(.footnote)
                            .foregroundStyle(RouteProfileEditor.color(rule.action)).lineLimit(1)
                    }
                    Text(rule.conditions).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    if rule.disabled {
                        Text("Выключено: остаётся в профиле, но не используется").font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .opacity(rule.disabled ? 0.45 : 1)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Toggle("", isOn: Binding(get: { !rule.disabled }, set: { rule.disabled = !$0 })).labelsHidden()
        }
        .padding(.vertical, 2)
    }
}

/// RawlineMobile's RouteRuleActivity: "Правило" (name, action, outbound), "Совпадение" (the usual conditions) and
/// the rest folded under "Дополнительно (задано N)". iOS keeps what sing-box can do here: no processes, packages,
/// Wi-Fi or network-type conditions (a VPN on iOS is told none of them).
struct RouteRuleEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State var rule: RouteRuleModel
    var isNew = false
    let save: (RouteRuleModel) -> Void
    var delete: ((RouteRuleModel) -> Void)?
    @State private var original: RouteRuleModel?
    @State private var advanced = false
    /// The ranges field as typed: a range is only one once its colon is in ("1", "10", "100" on the way to
    /// "1000:2000" stay here instead of turning into ports).
    @State private var rangeDraft: [String]?
    @State private var catchAll = false
    @State private var unsavedPrompt = false

    private var verb: Binding<String> {
        Binding(get: { rule.action == "block" ? "reject" : "route" },
                set: { rule.action = $0 == "reject" ? "block" : (rule.action == "block" ? "proxy" : rule.action) })
    }

    var body: some View {
        Form {
            Section("Правило") {
                TextField("Имя", text: $rule.name)
                Picker("Действие", selection: verb) {
                    Text("route").tag("route")
                    Text("reject").tag("reject")
                }
                if rule.action != "block" {
                    Picker("Исходящий", selection: $rule.action) {
                        Text("proxy").tag("proxy")
                        Text("direct").tag("direct")
                    }
                }
            }.mobileRow()
            Section("Совпадение") {
                lines("Суффикс домена", "По одному суффиксу в строке; google.com совпадает с google.com и его поддоменами", $rule.domainSuffix)
                lines("Домен", "По одному полному доменному имени в строке", $rule.domain)
                lines("IP CIDR", "По одному адресу или CIDR в строке, напр. 10.0.0.0/8", $rule.ipCIDR)
                lines("Наборы правил", "geosite-youtube, geoip-ru — по одному в строке", $rule.ruleSet)
                NavigationLink { appsList.mobileForm().navigationTitle("Приложения") } label: {
                    LabeledContent("Приложения", value: appsValue)
                }
            }.mobileRow()
            Section {
                Button {
                    withAnimation { advanced.toggle() }
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(advancedCount > 0 ? "Дополнительно (задано \(advancedCount))" : "Дополнительно").foregroundStyle(.primary)
                        Text(advanced ? "Скрыть остальные условия и параметры" : "Показать остальные условия и параметры")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if advanced {
                    lines("Ключевое слово домена", "По одной записи в строке", $rule.domainKeyword)
                    lines("Регулярное выражение домена", "По одному регулярному выражению в строке (синтаксис Go RE2)", $rule.domainRegex)
                    Toggle(isOn: $rule.ipIsPrivate) {
                        VStack(alignment: .leading) {
                            Text("IP частный")
                            Text("Совпадать с частными и локальными адресами назначения").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    lines("Порт", "По одному порту в строке", ports)
                    lines("Диапазон портов", "По одному диапазону в строке: 1000:2000, :2000 или 1000:", portRanges)
                    if unfinishedRanges {
                        Text("Диапазон пишется через двоеточие, например 1000:2000; строка без него не сохранится")
                            .font(.caption).foregroundStyle(.orange)
                    }
                    Picker("Сеть", selection: $rule.network) {
                        Text("Не задано").tag("")
                        Text("tcp").tag("tcp")
                        Text("udp").tag("udp")
                    }
                    NavigationLink { protocols.mobileForm().navigationTitle("Протокол") } label: {
                        LabeledContent("Протокол", value: rule.proto.isEmpty ? String(localized: "Не задано") : rule.proto.joined(separator: ", "))
                    }
                    Toggle(isOn: $rule.invert) {
                        VStack(alignment: .leading) {
                            Text("Инвертировать")
                            Text("Совпадать с соединениями, которым условия не соответствуют").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }.mobileRow()
            if !isNew, delete != nil {
                Section {
                    Button("Удалить правило", role: .destructive) { delete?(rule); dismiss() }
                }.mobileRow()
            }
        }
        .mobileForm()
        .navigationTitle("Маршрутное правило")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if original == nil { original = rule }
        }
        .interactiveDismissDisabled(rule != original)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button { if rule != original { unsavedPrompt = true } else { dismiss() } } label: { Image(systemName: "xmark") }
                    .accessibilityLabel("Закрыть")
            }
            ToolbarItem(placement: .confirmationAction) { Button("Сохранить") { trySave() } }
        }
        .confirmationDialog("Сохранить изменения?", isPresented: $unsavedPrompt, titleVisibility: .visible) {
            Button("Сохранить") { trySave() }
            Button("Не сохранять", role: .destructive) { dismiss() }
            Button("Отмена", role: .cancel) {}
        }
        .alert("Без условий", isPresented: $catchAll) {
            Button("Нет", role: .cancel) {}
            Button("Да") { finish() }
        } message: {
            Text("У этого правила нет условий, поэтому оно совпадает с любым соединением. Всё равно сохранить?")
        }
    }

    private func trySave() {
        rule.name = rule.name.trimmingCharacters(in: .whitespaces)
        for key in [\RouteRuleModel.domain, \.domainSuffix, \.domainKeyword, \.domainRegex, \.ipCIDR, \.ruleSet, \.port] {
            rule[keyPath: key] = rule[keyPath: key].map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
        if rule.hasNoConditions { catchAll = true } else { finish() }
    }

    private func finish() {
        save(rule)
        dismiss()
    }

    /// What "Дополнительно" holds, set: its count in the title as RawlineMobile shows it.
    private var advancedCount: Int {
        [!rule.domainKeyword.isEmpty, !rule.domainRegex.isEmpty, rule.ipIsPrivate, !rule.port.filter { !$0.contains(":") }.isEmpty,
         !rule.port.filter { $0.contains(":") }.isEmpty, !rule.network.isEmpty, !rule.proto.isEmpty, rule.invert].filter { $0 }.count
    }

    /// RawlineMobile keeps "port" and "port_range" apart; here both live in `port`, a range with its colon.
    private var ports: Binding<[String]> {
        Binding(get: { rule.port.filter { !$0.contains(":") } },
                set: { rule.port = $0 + rule.port.filter { $0.contains(":") } })
    }
    private var portRanges: Binding<[String]> {
        Binding(get: { rangeDraft ?? rule.port.filter { $0.contains(":") } },
                set: { typed in
                    rangeDraft = typed
                    let ranges = typed.map { $0.replacingOccurrences(of: "-", with: ":") }.filter { $0.contains(":") }
                    rule.port = rule.port.filter { !$0.contains(":") } + ranges
                })
    }

    /// Lines of the ranges field that are not a range yet (no colon): they are not saved.
    private var unfinishedRanges: Bool {
        (rangeDraft ?? []).contains { line in
            let v = line.trimmingCharacters(in: .whitespaces)
            return !v.isEmpty && !v.contains(":") && !v.contains("-")
        }
    }

    private var protocols: some View {
        Form {
            Section {
                ForEach(["tls", "http", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp"], id: \.self) { p in
                    Toggle(p, isOn: Binding(get: { rule.proto.contains(p) }, set: { on in
                        rule.proto.removeAll { $0 == p }
                        if on { rule.proto.append(p) }
                    }))
                }
            } footer: {
                Text("Протокол, который определил sniff соединения.")
            }.mobileRow()
        }
    }

    private var appsValue: String {
        let on = AppSites.all.filter { app in app.tags.allSatisfy(rule.ruleSet.contains) }
        return on.isEmpty ? String(localized: "Не задано") : on.map(\.name).joined(separator: ", ")
    }

    /// Apps by their sites: iOS gives a VPN no way to tell which app opened a connection (per-app VPN needs
    /// MDM-managed apps), so an app is matched by the SagerNet geosite/geoip lists of its services.
    private var appsList: some View {
        Form {
            Section {
                ForEach(AppSites.all, id: \.name) { app in
                    Toggle(app.name, isOn: Binding(get: { app.tags.allSatisfy(rule.ruleSet.contains) }, set: { on in
                        rule.ruleSet.removeAll { app.tags.contains($0) }
                        rule.ipCIDR.removeAll { app.cidrs.contains($0) }
                        if on {
                            rule.ruleSet += app.tags
                            rule.ipCIDR += app.cidrs
                        }
                    }))
                }
            } footer: {
                Text("iOS не сообщает VPN, какое приложение открыло соединение (раздельный VPN по приложениям работает только на устройствах под управлением MDM). Поэтому приложение узнаётся по адресам его сервисов: списки скачиваются напрямую при подключении.")
            }.mobileRow()
        }
    }

    private func lines(_ title: LocalizedStringKey, _ hint: String, _ values: Binding<[String]>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.footnote).foregroundStyle(.secondary)
            TextField(hint, text: Binding(get: { values.wrappedValue.joined(separator: "\n") },
                                          set: { values.wrappedValue = $0.components(separatedBy: .newlines) }), axis: .vertical)
                .lineLimit(1...8)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.callout.monospaced())
        }
        .padding(.vertical, 2)
    }
}

extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(red: CGFloat(rgb >> 16 & 0xFF) / 255, green: CGFloat(rgb >> 8 & 0xFF) / 255, blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)
    }
}

struct RouteTesterView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var host = ""
    @State private var port = "443"
    @State private var network = "tcp"
    @State private var proto = "tls"
    @State private var verdict: Verdict?
    @State private var error: String?
    @State private var busy = false

    struct Verdict: Decodable {
        struct Step: Decodable, Identifiable {
            var index: Int
            var rule: String
            var matched: Bool
            var note: String?
            var id: Int { index }
        }
        var outbound: String
        var rule: Int
        var addresses: [String]?
        var steps: [Step]
    }

    var body: some View {
        Form {
            Section {
                TextField("Домен или IP", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                TextField("Порт", text: $port).keyboardType(.numberPad)
                Picker("Сеть", selection: $network) { Text("TCP").tag("tcp"); Text("UDP").tag("udp") }
                Picker("Протокол", selection: $proto) {
                    Text("Не определён").tag("")
                    ForEach(["tls", "http", "quic", "dns", "stun", "bittorrent"], id: \.self) { Text($0.uppercased()).tag($0) }
                }
                Button(busy ? "Проверяю…" : "Проверить") { Task { await run() } }.disabled(host.isEmpty || busy || store.selected == nil)
            } footer: {
                Text("Конфиг собирается для выбранного сервера «\(store.selected?.name ?? "—")» с текущими настройками и профилем «\(RouteProfileStore.shared.currentName)».")
            }.mobileRow()
            if let error { Section { Text(error).foregroundStyle(.red) }.mobileRow() }
            if let verdict {
                Section("Итог") {
                    LabeledContent("Куда", value: Self.title(verdict.outbound))
                    LabeledContent("Правило", value: verdict.rule < 0 ? String(localized: "никакое — по умолчанию") : "#\(verdict.rule + 1)")
                    if let addresses = verdict.addresses, !addresses.isEmpty { LabeledContent("Адреса", value: addresses.prefix(3).joined(separator: ", ")) }
                }.mobileRow()
                Section("Путь по правилам") {
                    ForEach(verdict.steps) { step in
                        HStack(alignment: .top) {
                            Image(systemName: step.matched ? "checkmark.circle.fill" : step.note?.contains("not judged") == true ? "questionmark.circle" : "circle")
                                .foregroundStyle(step.matched ? .green : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("#\(step.index + 1) \(step.rule)").font(.system(.caption, design: .monospaced))
                                if let note = step.note, !note.isEmpty {
                                    Text(note.contains("not judged") ? String(localized: "удалённый список: офлайн не проверяется") : note)
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }.mobileRow()
            }
        }
        .mobileForm()
        .navigationTitle("Проверка маршрута")
    }

    static func title(_ outbound: String) -> String {
        switch outbound {
        case "proxy": return String(localized: "через сервер")
        case "direct": return String(localized: "напрямую")
        case "reject": return String(localized: "блокировка")
        case "hijack-dns": return String(localized: "DNS туннеля")
        default: return outbound
        }
    }

    private func run() async {
        guard let profile = store.selected else { return }
        busy = true
        defer { busy = false }
        error = nil
        var err: NSError?
        let settings = VPNController.routedSettings(store.settings.json, profile: profile)
        let config = RliosBuildConfigJSON(profile.json, settings, &err)
        if let err { error = err.localizedDescription; return }
        let host = host, port = Int(port) ?? 443, network = network, proto = proto
        let result: Result<String, Error> = await Task.detached {
            var e: NSError?
            let out = RliosRouteTest(config, host, port, network, proto, &e)
            if let e { return .failure(e) }
            return .success(out)
        }.value
        switch result {
        case .success(let text):
            verdict = try? JSONDecoder().decode(Verdict.self, from: Data(text.utf8))
        case .failure(let e):
            error = e.localizedDescription
        }
    }
}

/// Popular apps and the SagerNet sing-geosite / sing-geoip lists that cover their services.
enum AppSites {
    struct App {
        let name: String
        let tags: [String]
        /// Address ranges for apps that connect by IP (Telegram's published cidr.txt).
        var cidrs: [String] = []
    }

    static let all: [App] = [
        App(name: "Telegram", tags: ["geosite-telegram"], cidrs: [
            "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22",
            "91.105.192.0/23", "149.154.160.0/20", "185.76.151.0/24",
            "2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2a0a:f280::/32",
        ]),
        App(name: "YouTube", tags: ["geosite-youtube"]),
        App(name: "Instagram", tags: ["geosite-instagram"]),
        App(name: "Facebook", tags: ["geosite-facebook"]),
        App(name: "WhatsApp", tags: ["geosite-whatsapp"]),
        App(name: "X (Twitter)", tags: ["geosite-twitter"]),
        App(name: "TikTok", tags: ["geosite-tiktok"]),
        App(name: "Discord", tags: ["geosite-discord"]),
        App(name: "ChatGPT", tags: ["geosite-openai"]),
        App(name: "Netflix", tags: ["geosite-netflix"]),
        App(name: "Spotify", tags: ["geosite-spotify"]),
        App(name: "Google", tags: ["geosite-google"]),
        App(name: "GitHub", tags: ["geosite-github"]),
        App(name: "Steam", tags: ["geosite-steam"]),
        App(name: "Apple", tags: ["geosite-apple"]),
        App(name: "Microsoft", tags: ["geosite-microsoft"]),
    ]
}
