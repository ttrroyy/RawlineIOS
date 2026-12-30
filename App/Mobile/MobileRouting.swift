import RawlineCore
import SwiftUI

/// RawlineMobile's RouteFragment: the route profiles as glass cards, "+" for new and imported ones, and under them
/// what holds for every profile.
struct MobileRoutingView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.palette) private var palette
    @ObservedObject private var routes = RouteProfileStore.shared
    @ObservedObject private var imports = RouteImports.shared
    @State private var editing: RouteProfileModel?
    @State private var deleting: RouteProfileModel?
    @State private var qr: QRLink?
    @State private var pasting = false
    @State private var pasted = ""
    @State private var loading = false
    @State private var testing = false

    var body: some View {
        Form {
            Section {
                card(nil)
                ForEach(routes.profiles) { card($0) }
                    .onMove { routes.profiles.move(fromOffsets: $0, toOffset: $1) }
                Button { editing = RouteProfileModel(name: String(localized: "Новый профиль")) } label: {
                    Text("Добавить профиль").font(.geologica(15, .bold)).foregroundStyle(palette.text)
                        .frame(maxWidth: .infinity).frame(height: 52).glass()
                }
                .buttonStyle(PressScale())
                .cardRow()
            } header: { Text("Профили") } footer: {
                Text("Нажмите на профиль, чтобы включить его. Удерживайте, чтобы переставить. Если подписка пришла со своей маршрутизацией, работает она: переключиться можно на главном экране, в окне «Маршрутизирующий профиль».")
            }
            general
            Section {
                NavigationLink { DNSSettingsView() } label: { Text("Настройки DNS") }
                Button { testing = true } label: { Text("Проверка маршрута").foregroundStyle(palette.text) }
                NavigationLink { PerAppShortcutsGuideView() } label: {
                    HStack {
                        Text("По приложениям (Команды iOS)")
                        Spacer()
                        Text("Эксп.").font(.geologica(12)).foregroundStyle(palette.muted)
                    }
                }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Маршрутизация")
        .toolbar(.visible, for: .navigationBar)
        .toolbar { ToolbarItem(placement: .primaryAction) { menu } }
        .navigationDestination(isPresented: $testing) { RouteTesterView() }
        .sheet(item: $editing) { profile in
            NavigationStack { RouteProfileEditor(profile: profile) }.mobileThemed()
        }
        .sheet(item: $qr) { ServerQRView(title: $0.title, link: $0.link, note: "Код содержит правила профиля, без паролей серверов.").mobileThemed() }
        .alert("Импорт маршрутизирующего профиля", isPresented: $pasting) {
            TextField("Ссылка, адрес https:// или JSON", text: $pasted).textInputAutocapitalization(.never)
            Button("Добавить") {
                let text = pasted
                pasted = ""
                open(text)
            }
            Button("Отмена", role: .cancel) { pasted = "" }
        }
        .confirmationDialog("Удалить маршрутизирующий профиль?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            titleVisibility: .visible, presenting: deleting) { profile in
            Button("Удалить «\(profile.name)»", role: .destructive) {
                let current = routes.currentID == profile.id
                routes.delete(profile)
                if current { reload() }
            }
            Button("Отмена", role: .cancel) {}
        }
        .overlay { if loading { ProgressView().controlSize(.large).padding(28).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18)) } }
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }

    private var menu: some View {
        Menu {
            Button { editing = RouteProfileModel(name: String(localized: "Новый профиль")) } label: { Label("Новый профиль", systemImage: "plus") }
            Button { pasting = true } label: { Label("Ссылка или адрес", systemImage: "link") }
            Button { open(UIPasteboard.general.string ?? "") } label: { Label("Импорт из буфера", systemImage: "doc.on.clipboard") }
            Menu {
                ForEach(RouteImports.collections, id: \.url) { item in Button(item.name) { open(item.url) } }
            } label: { Label("Загрузить готовые профили", systemImage: "square.and.arrow.down") }
            Button { Task { await imports.updateAll() } } label: { Label("Обновить все удалённые", systemImage: "arrow.triangle.2.circlepath") }
        } label: { Image(systemName: "plus").font(.system(size: 20)).frame(width: 40, height: 40) }
        .accessibilityLabel("Добавить")
    }

    private func open(_ text: String) {
        guard !loading else { return }
        loading = true
        Task {
            await imports.open(text)
            loading = false
        }
    }

    /// The profile in effect changed: a running tunnel takes it at once (RouteQuickSwitch.switchTo).
    private func reload() {
        vpn.reload(store)
    }

    private func card(_ profile: RouteProfileModel?) -> some View {
        let current = routes.currentID == profile?.id
        return HStack(spacing: 4) {
            Button {
                guard !current else { return }
                routes.currentID = profile?.id
                store.message = String(localized: "Маршрутизирующий профиль: \(routes.currentName)")
                reload()
            } label: {
                HStack(spacing: 12) {
                    ChoiceMark(current)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(profile.map(\.name) ?? String(localized: "По умолчанию")).font(.geologica(16, .bold)).lineLimit(1)
                        Text(profile.map(summary) ?? String(localized: "Всё через сервер, кроме общих правил ниже"))
                            .font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(2)
                        if let profile, profile.remoteURL != nil {
                            Text(remote(profile)).font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(2)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(current ? .isSelected : [])
            if let profile {
                if imports.updating.contains(profile.id) { ProgressView().frame(width: 40, height: 44) }
                Button { editing = profile } label: { Image(systemName: "pencil").font(.system(size: 18)).frame(width: 40, height: 44).contentShape(Rectangle()) }
                    .buttonStyle(.plain).accessibilityLabel("Изменить")
                Menu { actions(profile) } label: {
                    Image(systemName: "ellipsis").font(.system(size: 18)).frame(width: 40, height: 44).contentShape(Rectangle())
                }
                .buttonStyle(.plain).accessibilityLabel("Ещё")
            }
        }
        .foregroundStyle(palette.text)
        .padding(.leading, 14).padding(.trailing, 6).padding(.vertical, 8)
        .frame(minHeight: 64)
        .glass(MobilePalette.row, tint: current ? palette.accent : nil)
        .cardRow()
    }

    @ViewBuilder private func actions(_ profile: RouteProfileModel) -> some View {
        Button { editing = profile } label: { Label("Изменить", systemImage: "pencil") }
        Button {
            var copy = profile
            copy.id = UUID()
            copy.name += String(localized: " (копия)")
            routes.upsert(copy)
        } label: { Label("Дублировать", systemImage: "plus.square.on.square") }
        Button {
            guard let link = RouteImports.link(profile) else { return }
            UIPasteboard.general.string = link
            store.message = String(localized: "Ссылка на профиль скопирована")
        } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
        Button {
            if let link = RouteImports.link(profile) { qr = QRLink(title: profile.name, link: link) }
        } label: { Label("Показать QR-код", systemImage: "qrcode") }
        if profile.remoteURL != nil {
            Button {
                Task { store.message = await imports.update(profile.id) ?? String(localized: "Профиль «\(profile.name)» обновлён") }
            } label: { Label("Обновить", systemImage: "arrow.triangle.2.circlepath") }
        }
        Button(role: .destructive) { deleting = profile } label: { Label("Удалить", systemImage: "trash") }
    }

    private func summary(_ profile: RouteProfileModel) -> String {
        String(localized: "Правил: \(profile.rules.filter { !$0.disabled }.count) · остальное: \(RouteProfileEditor.actionTitle(profile.defaultOutbound).lowercased())")
    }

    private func remote(_ profile: RouteProfileModel) -> String {
        let when = profile.updated.map { String(localized: "Удалённый · обновлён \($0.formatted(date: .numeric, time: .shortened))") }
            ?? String(localized: "Удалённый · ещё не обновлялся")
        return when + (profile.autoUpdate == false ? String(localized: " · автообновление выкл.") : "")
    }

    @ViewBuilder private var general: some View {
        Section {
            Toggle("Российские сайты напрямую", isOn: $store.settings.directRU)
            Toggle(isOn: $store.settings.adblock) { hint("Блокировать рекламу", "Список adblockfilters, занимает около 3 МБ памяти туннеля") }
            Toggle(isOn: $store.settings.blockQUIC) { hint("Блокировать QUIC", "Сайты переходят на TCP: через сервер это часто быстрее") }
            NavigationLink { RuleSetsView() } label: { LabeledContent("Свои списки", value: "\(store.settings.ruleSets.count)") }
        } header: { Text("Для всех профилей") } footer: {
            Text("Российские сайты — домены .ru, .su, .рф и российские IP-адреса. Изменения действуют со следующего подключения.")
        }.mobileRow()
        Section {
            ChoiceRow("Откуда загружать", selection: $store.settings.ruleSetMirror, options: Self.mirrors)
            ChoiceRow("Обновлять списки", selection: $store.settings.ruleSetHours,
                      options: [(Text("Раз в неделю"), 0), (Text("Раз в день"), 24), (Text("Раз в 3 дня"), 72), (Text("Раз в месяц"), 720)])
            ChoiceRow("Обновлять удалённые профили", selection: $store.settings.routeUpdateHours,
                      options: [(Text("Раз в 6 часов"), 6), (Text("Раз в день"), 24), (Text("Раз в неделю"), 168), (Text("Вручную"), 0)])
        } header: { Text("Списки сайтов и адресов (гео)") } footer: {
            Text("Нужные списки загружаются сами при подключении. Если GitHub у вас не открывается, выберите зеркало.")
        }.mobileRow()
        Section {
            ChoiceRow("Определять адрес сайта заранее", selection: $store.settings.resolveStrategy,
                      options: [(Text("Нет"), ""), (Text("Сначала IPv4"), "prefer_ipv4"), (Text("Сначала IPv6"), "prefer_ipv6"),
                                (Text("Только IPv4"), "ipv4_only"), (Text("Только IPv6"), "ipv6_only")])
        } footer: { Text("Нужно, если правила по IP-адресам должны срабатывать и для сайтов, открытых по имени.") }.mobileRow()
    }

    private func hint(_ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(text).font(.geologica(12)).foregroundStyle(palette.muted)
        }
    }

    static let mirrors: [(Text, Int)] = [(Text(verbatim: "GitHub"), 0), (Text(verbatim: "jsDelivr (testingcf)"), 1), (Text(verbatim: "jsDelivr (gcore)"), 2),
                                         (Text(verbatim: "jsDelivr (quantil)"), 3), (Text(verbatim: "jsDelivr (fastly)"), 4), (Text(verbatim: "jsDelivr (cdn)"), 5)]
}

extension View {
    /// A glass card as a form row: no plate of the form's own.
    func cardRow() -> some View {
        listRowBackground(Color.clear).listRowSeparator(.hidden).listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
    }
}

/// Where a rule sends what it matches: three chips and "Другой сервер".
struct RouteTarget: View {
    @Environment(\.palette) private var palette
    @Binding var rule: RouteRuleModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Куда направлять").font(.footnote).foregroundStyle(palette.muted)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(["proxy", "direct", "block", "warp_bypass"], id: \.self) { action in
                        RouteChip(title: RouteProfileEditor.actionTitle(action), selected: rule.action == action && rule.server == nil) {
                            rule.action = action
                            rule.server = nil
                        }
                    }
                }
                .padding(1)
            }
        }
        .padding(.vertical, 4)
        NavigationLink { RouteOutboundPicker(rule: $rule) } label: {
            LabeledContent("Другой сервер", value: rule.action == "proxy" && rule.server != nil ? RouteServers.title(rule.server) : String(localized: "Не выбран"))
        }
    }
}

/// RawlineMobile's "Добавить правило" (MobileRoutingFragment.newRule): what, then where to; nothing else.
struct QuickRuleView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    let add: (RouteRuleModel) -> Void
    let detailed: (RouteRuleModel) -> Void
    @State private var kind = "sites"
    @State private var text = ""
    @State private var rule = RouteRuleModel()
    @State private var problem: String?

    var body: some View {
        Form {
            Section {
                Picker("Что", selection: $kind) {
                    Text("Сайты").tag("sites")
                    Text("IP").tag("ip")
                    Text("Сервисы").tag("apps")
                }
                .pickerStyle(.segmented)
                if kind == "apps" {
                    AppSitesToggles(rule: $rule)
                } else {
                    TextField(kind == "sites" ? "example.com" : "10.0.0.0/8", text: $text, axis: .vertical).lineLimit(3...8)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                }
                if let problem { Text(problem).font(.footnote).foregroundStyle(palette.bad) }
            } footer: {
                switch kind {
                case "sites": Text("Адреса сайтов через пробел, запятую или с новой строки. Поддомены входят. Можно вставить ссылку.")
                case "ip": Text("IP-адреса или сети CIDR.")
                default: Text("iOS не говорит VPN, какое приложение открыло соединение, поэтому сервис узнаётся по его сайтам и адресам.")
                }
            }.mobileRow()
            Section { RouteTarget(rule: $rule) }.mobileRow()
            Section {
                Button("Подробный редактор") {
                    guard let ready = build(strict: false) else { return }
                    dismiss()
                    detailed(ready)
                }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Добавить правило")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Добавить") {
                    guard let ready = build(strict: true) else { return }
                    add(ready)
                    dismiss()
                }
            }
        }
        .onChange(of: kind) { _ in problem = nil }
    }

    private func build(strict: Bool) -> RouteRuleModel? {
        var ready = rule
        if kind != "apps" {
            (ready.ruleSet, ready.ipCIDR) = ([], [])
            let items = text.components(separatedBy: CharacterSet(charactersIn: " ,;\n\t")).filter { !$0.isEmpty }
            let read = items.map { kind == "sites" ? Self.site($0) : Self.network($0) }
            if let bad = read.firstIndex(of: nil) {
                problem = String(localized: "Не подходит: \(items[bad])")
                return nil
            }
            if kind == "sites" { ready.domainSuffix = read.compactMap { $0 } } else { ready.ipCIDR = read.compactMap { $0 } }
        }
        if strict, ready.hasNoConditions {
            problem = String(localized: "Введите хотя бы одно значение")
            return nil
        }
        if !ready.hasNoConditions {
            let names = kind == "apps" ? AppSites.all.filter { $0.tags.allSatisfy(ready.ruleSet.contains) }.map(\.name) : ready.domainSuffix + ready.ipCIDR
            ready.name = names.prefix(3).joined(separator: ", ") + (names.count > 3 ? " +\(names.count - 3)" : "")
        }
        problem = nil
        return ready
    }

    /// "https://www.example.com/page" → www.example.com, "*.example.com" → example.com; nil for no domain.
    static func site(_ text: String) -> String? {
        var host = text.lowercased()
        if let scheme = host.range(of: "://") { host = String(host[scheme.upperBound...]) }
        host = String(host.prefix { !"/?#:".contains($0) })
        while host.hasPrefix("*") || host.hasPrefix(".") { host.removeFirst() }
        while host.hasSuffix(".") { host.removeLast() }
        // As the network asks for it: "пример.рф" is xn--e1afmkfd.xn--p1ai there.
        if !host.allSatisfy(\.isASCII) { host = URL(string: "https://\(host)")?.host.flatMap { $0.allSatisfy(\.isASCII) ? $0 : nil } ?? "" }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-_.")
        guard !host.isEmpty, host.unicodeScalars.allSatisfy(allowed.contains), network(host) == nil else { return nil }
        return host
    }

    static func network(_ text: String) -> String? {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        var v4 = in_addr(), v6 = in6_addr()
        let is4 = inet_pton(AF_INET, parts[0], &v4) == 1
        guard is4 || inet_pton(AF_INET6, parts[0], &v6) == 1 else { return nil }
        if parts.count == 1 { return text }
        guard parts.count == 2, let bits = Int(parts[1]), (0...(is4 ? 32 : 128)).contains(bits) else { return nil }
        return text
    }
}

/// Services by their lists, one switch each.
struct AppSitesToggles: View {
    @Binding var rule: RouteRuleModel

    var body: some View {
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
    }
}

/// The catalogue of rule-sets with a search (RawlineMobile's rule-set field with its suggestions).
struct RuleSetPicker: View {
    @Environment(\.palette) private var palette
    @Binding var selected: [String]
    @State private var search = ""
    @State private var link = ""

    private static let names: [String] = RliosRuleSetNames().components(separatedBy: "\n")

    private var found: [String] {
        let words = search.lowercased().split(separator: " ")
        guard !words.isEmpty else {
            return Self.names.filter { ["geosite-ru-blocked", "geosite-category-ru", "geoip-ru", "geosite-category-ads-all", "geosite-youtube", "geosite-telegram",
                                        "geoip-telegram", "geosite-google", "geosite-openai", "geosite-discord", "geosite-instagram", "geosite-tiktok"].contains($0) }
        }
        return Array(Self.names.lazy.filter { name in words.allSatisfy { name.contains($0) } }.prefix(100))
    }

    var body: some View {
        Form {
            if !selected.isEmpty {
                Section("Выбраны") {
                    ForEach(selected, id: \.self) { name in row(name, on: true) }
                }.mobileRow()
            }
            Section {
                ForEach(found.filter { !selected.contains($0) }, id: \.self) { name in row(name, on: false) }
            } header: { Text(search.isEmpty ? "Популярные" : "Найдены") } footer: {
                Text("Всего списков: \(Self.names.count). geosite — сайты, geoip — адреса; ищите по названию сервиса или коду страны.")
            }.mobileRow()
            Section("Свой список") {
                HStack {
                    TextField("https://…/list.srs", text: $link).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Button("Добавить") {
                        let address = link.trimmingCharacters(in: .whitespaces)
                        if !selected.contains(address) { selected.append(address) }
                        link = ""
                    }
                    .buttonStyle(.borderless)
                    .disabled(!link.trimmingCharacters(in: .whitespaces).lowercased().hasPrefix("https://"))
                }
            }.mobileRow()
        }
        .mobileForm()
        .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "Например, youtube или ru")
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .navigationTitle("Списки")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func row(_ name: String, on: Bool) -> some View {
        Button { if on { selected.removeAll { $0 == name } } else { selected.append(name) } } label: {
            HStack {
                Text(name).foregroundStyle(palette.text).multilineTextAlignment(.leading)
                Spacer()
                ChoiceMark(on, many: true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Experimental per-app VPN bypass guide via Apple Shortcuts Personal Automations.
/// iOS does not expose app bundle IDs to NetworkExtension, so Apple Shortcuts automations
/// ("When App is opened / closed") paired with Rawline's Pause/Resume intents are the native workaround.
struct PerAppShortcutsGuideView: View {
    @Environment(\.palette) private var palette
    @Environment(\.openURL) private var openURL

    var body: some View {
        Form {
            Section {
                Text("iOS не передаёт VPN-расширениям, какое приложение отправило трафик, поэтому прямое разделение по приложениям на уровне туннеля недоступно. Вместо этого можно автоматически приостанавливать Rawline при открытии выбранных приложений и возвращать его при сворачивании через встроенное приложение «Команды».")
                    .font(.geologica(13)).foregroundStyle(palette.muted)
            } header: { Text("Экспериментально") }.mobileRow()

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("1. Откройте «Команды» → вкладка «Автоматизация» → «+».").font(.geologica(14))
                    Text("2. Выберите триггер «Приложение» → укажите нужные приложения (например, банки или госуслуги).").font(.geologica(14))
                    Text("3. Отметьте «Открыто» и «Немедленный запуск» → «Новая пустая автоматизация».").font(.geologica(14))
                    Text("4. Найдите действие Rawline → «Приостановить Rawline для приложения».").font(.geologica(14))
                }
                .padding(.vertical, 4)
            } header: { Text("Автоматизация 1: выключение при входе") }.mobileRow()

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("1. Создайте вторую автоматизацию с теми же приложениями.").font(.geologica(14))
                    Text("2. Отметьте «Закрыто» и «Немедленный запуск».").font(.geologica(14))
                    Text("3. Добавьте действие Rawline → «Возобновить Rawline после приложения».").font(.geologica(14))
                    Text("Если VPN изначально был выключен, при закрытии приложения он не включится сам.").font(.geologica(12)).foregroundStyle(palette.muted)
                }
                .padding(.vertical, 4)
            } header: { Text("Автоматизация 2: включение при выходе") }.mobileRow()

            Section {
                Button {
                    if let url = URL(string: "shortcuts://") { openURL(url) }
                } label: {
                    Label("Открыть приложение «Команды»", systemImage: "arrow.up.forward.app")
                        .font(.geologica(15, .bold)).foregroundStyle(palette.accent)
                }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("По приложениям")
        .navigationBarTitleDisplayMode(.inline)
    }
}
