import RawlineCore
import SwiftUI

/// RawlineMobile's DNS settings (settings_dns.xml, settings_dns_advanced.xml), what sing-box can do on iOS.
struct DNSSettingsView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    @State private var problem: String?

    var body: some View {
        Form {
            if let problem {
                Section { Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(palette.bad) }.mobileRow()
            }
            Section {
                server("Удалённый DNS", $store.settings.remoteDNS, Self.remote)
                Toggle("Без IPv6 у удалённого", isOn: $store.settings.dns.remoteNoIPv6)
                server("Прямой DNS", $store.settings.directDNS, Self.direct)
                Toggle("Без IPv6 у прямого", isOn: $store.settings.dns.directNoIPv6)
                server("Локальный DNS", $store.settings.dns.local, Self.local)
                ChoiceRow("Остальные сайты", selection: $store.settings.dns.final,
                          options: [(Text("Удалённый DNS"), ""), (Text("Прямой DNS"), "direct")])
            } header: { Text("Серверы") } footer: {
                Text("Удалённый DNS работает через сервер, прямой — мимо него, для сайтов, которые идут напрямую. Локальный находит адреса самих DNS-серверов.")
            }.mobileRow()
            Section {
                NavigationLink { DNSRulesView() } label: { LabeledContent("Правила DNS", value: "\(store.settings.dns.rules.count)") }
                NavigationLink { DNSHostsView() } label: { LabeledContent("Свои адреса сайтов", value: "\(store.settings.dns.hosts.count)") }
                Toggle(isOn: Binding(get: { !store.settings.dns.routingOff }, set: { store.settings.dns.routingOff = !$0 })) {
                    hint("DNS по правилам маршрутизации", "Сайты, которые идут напрямую, узнают адрес у прямого DNS")
                }
                Toggle(isOn: $store.settings.dns.fakeIP) {
                    hint("FakeDNS", "Приложение сразу получает условный адрес, а имя сайта узнаёт сервер")
                }
                if store.settings.dns.fakeIP { Toggle("FakeDNS только для IPv4", isOn: $store.settings.dns.fakeIPv4Only) }
            } header: { Text("Поведение") }.mobileRow()
            Section {
                Toggle("Не хранить ответы", isOn: $store.settings.dns.noCache)
                if !store.settings.dns.noCache {
                    Toggle("Не считать ответы устаревшими", isOn: $store.settings.dns.noExpire)
                    if !store.settings.dns.noExpire {
                        Toggle(isOn: $store.settings.dns.optimistic) {
                            hint("Оптимистичный кэш", "Сначала отдаёт старый ответ, новый узнаёт в фоне")
                        }
                        if store.settings.dns.optimistic { field("Хранить старые ответы", "3 дня", $store.settings.dns.optimisticTimeout) }
                    }
                    Toggle("Сохранять кэш между подключениями", isOn: $store.settings.dns.persist)
                    ChoiceRow("Размер кэша", selection: $store.settings.dns.capacity,
                              options: [(Text("Стандартный"), 0)] + [2048, 4096, 8192, 16384].map { (Text(verbatim: "\($0)"), $0) })
                }
            } header: { Text("Кэш") }.mobileRow()
            Section {
                field("Тайм-аут запроса", "10s", $store.settings.dns.timeout)
                Toggle(isOn: $store.settings.dns.reverse) {
                    hint("Обратное сопоставление", "Имя сайта для правил берётся из недавних ответов DNS")
                }
                Button("Вернуть стандартные настройки DNS", role: .destructive) {
                    store.settings.dns = DNSOptions()
                    store.settings.remoteDNS = VPNSettings().remoteDNS
                    store.settings.directDNS = VPNSettings().directDNS
                }
            } header: { Text("Дополнительно") } footer: {
                Text("Время пишется так: 5s, 500ms, 24h. Изменения действуют со следующего подключения.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Настройки DNS")
        .onAppear(perform: check)
        .onChange(of: store.settings) { _ in
            store.saveSettings()
            check()
        }
    }

    /// The config is built with a made-up server: a wrong address is said here, not by a failed connection.
    private func check() {
        var error: NSError?
        problem = RliosCheckSettings(store.settings.json, &error) ? nil : error?.localizedDescription
    }

    private func server(_ title: LocalizedStringKey, _ value: Binding<String>, _ offers: [DNSServerView.Offer]) -> some View {
        NavigationLink { DNSServerView(title: title, address: value, offers: offers) } label: {
            LabeledContent(title, value: offers.first { $0.address == value.wrappedValue }?.name ?? value.wrappedValue).lineLimit(1)
        }
    }

    private func hint(_ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
            Text(text).font(.geologica(12)).foregroundStyle(palette.muted)
        }
    }

    private func field(_ title: LocalizedStringKey, _ prompt: LocalizedStringKey, _ value: Binding<String>) -> some View {
        LabeledContent(title) {
            TextField(prompt, text: value).multilineTextAlignment(.trailing).textInputAutocapitalization(.never).autocorrectionDisabled()
        }
    }

    static let remote: [DNSServerView.Offer] = [
        .init("Cloudflare (DoH)", "https://1.1.1.1/dns-query"), .init("Cloudflare (DoT)", "tls://1.1.1.1"),
        .init("Google (DoH)", "https://8.8.8.8/dns-query"), .init("Google (DoT)", "tls://8.8.8.8"),
        .init("Quad9 (DoH)", "https://9.9.9.9/dns-query"), .init("AdGuard (DoH)", "https://94.140.14.14/dns-query"),
        .init("Cloudflare (UDP)", "1.1.1.1"), .init("Google (UDP)", "8.8.8.8"),
    ]
    static let direct: [DNSServerView.Offer] = [
        .init(String(localized: "Системный"), "local"), .init("Яндекс (UDP)", "77.88.8.8"), .init("Яндекс (DoH)", "https://77.88.8.8/dns-query"),
        .init("Cloudflare (UDP)", "1.1.1.1"), .init("Google (UDP)", "8.8.8.8"), .init("Google (DoH)", "https://8.8.8.8/dns-query"),
    ]
    static let local: [DNSServerView.Offer] = [
        .init(String(localized: "Системный"), ""), .init("Яндекс", "77.88.8.8"), .init("Cloudflare", "1.1.1.1"), .init("Google", "8.8.8.8"),
    ]
}

/// One DNS server: the usual ones to tap, or an address of one's own.
struct DNSServerView: View {
    struct Offer: Identifiable {
        let name: String
        let address: String
        var id: String { address }
        init(_ name: String, _ address: String) { self.name = name; self.address = address }
    }

    @Environment(\.palette) private var palette
    let title: LocalizedStringKey
    @Binding var address: String
    let offers: [Offer]
    @State private var own = ""

    var body: some View {
        Form {
            Section {
                ForEach(offers) { offer in
                    Button { address = offer.address } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(offer.name)
                                if !offer.address.isEmpty, offer.address != "local" {
                                    Text(offer.address).font(.geologica(12)).foregroundStyle(palette.muted)
                                }
                            }
                            Spacer()
                            if address == offer.address { Image(systemName: "checkmark").foregroundStyle(palette.accent) }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }.mobileRow()
            Section {
                TextField("https://dns.example/dns-query", text: $own)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    .onSubmit(use)
                Button("Использовать", action: use).disabled(own.trimmingCharacters(in: .whitespaces).isEmpty)
            } header: { Text("Свой сервер") } footer: {
                Text("Подходят https://, h3://, tls://, quic://, tcp://, udp:// или просто IP-адрес.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { if !offers.contains(where: { $0.address == address }) { own = address } }
    }

    private func use() {
        let text = own.trimmingCharacters(in: .whitespaces)
        if !text.isEmpty { address = text }
    }
}

/// Sites resolved through a server of their own (RawlineMobile's DNS rules).
struct DNSRulesView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    @State private var editing: DNSOptions.Rule?

    var body: some View {
        Form {
            Section {
                ForEach($store.settings.dns.rules) { $rule in
                    HStack {
                        Button { editing = rule } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.sites.prefix(2).joined(separator: ", ") + (rule.sites.count > 2 ? " +\(rule.sites.count - 2)" : "")).lineLimit(1)
                                Text("→ \(rule.server) · \(rule.direct ? String(localized: "напрямую") : String(localized: "через сервер"))")
                                    .font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(1)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        Toggle("", isOn: Binding(get: { !rule.disabled }, set: { rule.disabled = !$0 })).labelsHidden()
                    }
                }
                .onDelete { store.settings.dns.rules.remove(atOffsets: $0) }
                .onMove { store.settings.dns.rules.move(fromOffsets: $0, toOffset: $1) }
                Button { editing = DNSOptions.Rule() } label: { Label("Добавить правило", systemImage: "plus") }
            } footer: { Text("Сайты из правила узнают адрес у указанного в нём сервера. Срабатывает первое подходящее правило.") }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Правила DNS")
        .sheet(item: $editing) { rule in
            NavigationStack {
                DNSRuleEditor(rule: rule) { saved in
                    if let i = store.settings.dns.rules.firstIndex(where: { $0.id == saved.id }) { store.settings.dns.rules[i] = saved }
                    else { store.settings.dns.rules.append(saved) }
                }
            }
            .mobileThemed()
        }
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }
}

struct DNSRuleEditor: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @State var rule: DNSOptions.Rule
    let save: (DNSOptions.Rule) -> Void
    @State private var text = ""
    @State private var problem: String?

    var body: some View {
        Form {
            Section {
                TextField("example.com", text: $text, axis: .vertical).lineLimit(3...10)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: { Text("Сайты") } footer: {
                Text("По одному в строке: example.com (с поддоменами), full:example.com, keyword:слово, regexp:выражение, geosite:youtube.")
            }.mobileRow()
            Section {
                NavigationLink { DNSServerView(title: "Сервер", address: $rule.server, offers: DNSSettingsView.remote) } label: {
                    LabeledContent("Сервер", value: rule.server).lineLimit(1)
                }
                Toggle("Спрашивать напрямую, мимо VPN", isOn: $rule.direct)
            }.mobileRow()
            if let problem { Section { Text(problem).foregroundStyle(palette.bad) }.mobileRow() }
        }
        .mobileForm()
        .navigationTitle("Правило DNS")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { if text.isEmpty { text = rule.sites.joined(separator: "\n") } }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) { Button("Сохранить", action: finish) }
        }
    }

    private func finish() {
        rule.sites = text.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !rule.sites.isEmpty else {
            problem = String(localized: "Введите хотя бы одно значение")
            return
        }
        var trial = VPNSettings(), checked = rule
        checked.disabled = false
        trial.dns.rules = [checked]
        var error: NSError?
        guard RliosCheckSettings(trial.json, &error) else {
            problem = error?.localizedDescription
            return
        }
        save(rule)
        dismiss()
    }
}

/// Lines of a hosts file (RawlineMobile's predefined DNS records).
struct DNSHostsView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var text: String?

    var body: some View {
        Form {
            Section {
                TextField("10.0.0.5 nas.lan", text: Binding(get: { text ?? store.settings.dns.hosts.joined(separator: "\n") }, set: { typed in
                    text = typed
                    store.settings.dns.hosts = typed.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                }), axis: .vertical)
                .lineLimit(6...20).font(.system(.callout, design: .monospaced))
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            } footer: { Text("В каждой строке адрес и одно или несколько имён, как в файле hosts. Эти имена никуда не отправляются.") }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Свои адреса сайтов")
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }
}
