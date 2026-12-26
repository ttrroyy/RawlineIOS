import BackgroundTasks
import RawlineCore
import SwiftUI

/// One subscription: what the provider says (quota, expiry, announce, links), its filters, routing and updates
/// (RawlineMobile's group settings and subscription info).
struct SubscriptionView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @State var sub: Subscription
    /// As it was when this screen read it: only what was changed here is written, or an update that ran meanwhile
    /// would lose what the provider has just sent.
    @State private var read: Subscription?
    @State private var filterError: String?
    @State private var url = ""
    @State private var urlError: String?
    @State private var minutes = ""
    @State private var timeout = ""

    private var servers: Int { store.db.profiles.filter { $0.group == sub.id.uuidString }.count }

    var body: some View {
        Form {
            Section {
                TextField("Название", text: $sub.name)
                if sub.hidden == true {
                    LabeledContent("URL", value: "скрыт провайдером")
                } else {
                    TextField("URL", text: $url, axis: .vertical)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .font(.footnote).lineLimit(1...4)
                    if let urlError { Text(urlError).font(.footnote).foregroundStyle(.red) }
                }
                ChoiceRow("Правило сортировки серверов", selection: Binding(get: { sub.sortRule ?? 0 }, set: { sub.sortRule = $0 }),
                          options: [(Text("Не сортировать"), 0), (Text("По задержке"), 1), (Text("По имени"), 2)])
                LabeledContent("Серверов", value: "\(servers)")
                if let updated = sub.updated {
                    LabeledContent("Обновлена") { Text(updated, style: .relative) }
                }
                if let error = sub.lastError { Text(error).font(.footnote).foregroundStyle(.red) }
                Button("Обновить сейчас") {
                    // The edits on this screen (address, timeout, filters) first: the update uses them.
                    save()
                    // An address that is not http(s) is not saved: nothing to update from until it is fixed.
                    if urlError == nil { Task { await store.update(sub); reload() } }
                }
            }
            if let info = sub.info {
                Section("От провайдера") {
                    if let title = info.title, !title.isEmpty { LabeledContent("Профиль", value: title) }
                    if info.hasQuota == true {
                        let used = (info.upload ?? 0) + (info.download ?? 0)
                        if let total = info.total, total > 0 {
                            ProgressView(value: Double(min(used, total)), total: Double(total))
                            LabeledContent("Трафик", value: "\(Self.size(used)) из \(Self.size(total))")
                        } else {
                            LabeledContent("Трафик", value: Self.size(used))
                        }
                    }
                    if let expire = info.expire, expire > 0 {
                        LabeledContent("Действует до", value: Date(timeIntervalSince1970: TimeInterval(expire)).formatted(date: .abbreviated, time: .omitted))
                    }
                    if let hours = info.intervalHours { LabeledContent("Обновлять каждые", value: "\(hours) ч") }
                    if let announce = info.announce, !announce.isEmpty { Text(announce).font(.callout) }
                    if let web = info.webURL, let url = URL(string: web) { Link("Сайт провайдера", destination: url) }
                    if let support = info.supportURL, let url = URL(string: support) { Link("Поддержка", destination: url) }
                }
            }
            Section {
                TextField("Оставлять серверы (регулярное выражение)", text: Binding(get: { sub.include ?? "" }, set: { sub.include = $0 }))
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("Убирать серверы (регулярное выражение)", text: Binding(get: { sub.exclude ?? "" }, set: { sub.exclude = $0 }))
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                if let filterError { Text(filterError).font(.footnote).foregroundStyle(.red) }
                Toggle("Не использовать фильтр имён", isOn: Binding(get: { sub.ignoreFilters == true }, set: { sub.ignoreFilters = $0 }))
            } header: { Text("Фильтр по имени") } footer: {
                Text("Без учёта регистра, например «germany|нидерланды». Применяется при следующем обновлении.")
            }
            Section {
                TextField("Любые страны (например HK,JP или !RU)", text: Binding(get: { sub.countries ?? "" }, set: { sub.countries = $0.isEmpty ? nil : $0 }))
                    .textInputAutocapitalization(.characters).autocorrectionDisabled()
                if CountryRules(sub.countries ?? "") == nil {
                    Text("Используйте двухбуквенные коды стран через запятую, например DE,NL,FR.").font(.footnote).foregroundStyle(.red)
                }
            } header: { Text("Фильтр по стране выхода") } footer: {
                Text("HK,JP оставляет только эти страны, !RU убирает одну. После каждого обновления серверы с неизвестной страной проходят IP-тест, а серверы вне этих стран удаляются. Для большой подписки это займёт время.")
            }
            Section {
                Toggle("Удалить дублирующиеся профили", isOn: Binding(get: { sub.removeDuplicates == true }, set: { sub.removeDuplicates = $0 }))
                Toggle("Удалить недействительные профили", isOn: Binding(get: { sub.removeInvalid == true }, set: { sub.removeInvalid = $0 }))
                Toggle("Карточка сведений о подписке", isOn: Binding(get: { sub.showInfoCard != false }, set: { sub.showInfoCard = $0 }))
            } header: { Text("Обновление") } footer: {
                Text("Недействительные — серверы, которые это приложение не запускает. Применяется при следующем обновлении.")
            }
            Section {
                TextField("Тайм-аут запроса подписки (сек)", text: $timeout).keyboardType(.numberPad)
                TextField("UserAgent", text: Binding(get: { sub.userAgent ?? "" }, set: { sub.userAgent = $0.isEmpty ? nil : $0 }))
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("Период автообновления (мин)", text: $minutes).keyboardType(.numberPad)
                Toggle(isOn: Binding(get: { sub.allowInsecureRequests == true }, set: { sub.allowInsecureRequests = $0 ? true : nil })) {
                    Text("Разрешать недействительный TLS-сертификат подписки")
                    Text("Не проверять сертификат сайта при загрузке этой подписки. Настройки TLS серверов не изменяются.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } header: { Text("Запрос") } footer: {
                Text("Пусто — по умолчанию: 30 с, UserAgent Happ, период от провайдера (иначе 12 ч). Период — не меньше 15 минут.")
            }
            Section {
                Toggle("Обновлять автоматически", isOn: Binding(get: { sub.autoUpdate != false }, set: { sub.autoUpdate = $0 }))
                if sub.route != nil {
                    Toggle("Маршрутизация провайдера", isOn: Binding(get: { sub.useRoute != false }, set: { sub.useRoute = $0 }))
                }
            } footer: {
                if sub.route != nil {
                    Text("Провайдер прислал правила: какие сайты идут напрямую, через прокси или блокируются. Они действуют для серверов этой подписки.")
                }
            }
        }
        .mobileForm()
        .navigationTitle(sub.name)
        .onAppear {
            if read == nil { read = sub }
            url = sub.url
            minutes = sub.updateMinutes.map(String.init) ?? ""
            timeout = sub.timeoutSeconds.map(String.init) ?? ""
        }
        .onDisappear(perform: save)
    }

    private func reload() {
        if let fresh = store.db.subscriptions.first(where: { $0.id == sub.id }) { (sub, read) = (fresh, fresh) }
    }

    private func save() {
        if sub.hidden != true {
            let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
            if let u = URL(string: trimmed), ["http", "https"].contains(u.scheme?.lowercased() ?? ""), u.host != nil {
                sub.url = trimmed
                urlError = nil
            } else {
                urlError = String(localized: "Нужен адрес http(s)://")
            }
        }
        if CountryRules(sub.countries ?? "") == nil { sub.countries = store.db.subscriptions.first { $0.id == sub.id }?.countries }
        sub.updateMinutes = Int(minutes.trimmingCharacters(in: .whitespaces)).flatMap { $0 > 0 ? $0 : nil }
        sub.timeoutSeconds = Int(timeout.trimmingCharacters(in: .whitespaces)).flatMap { $0 > 0 ? $0 : nil }
        var error: NSError?
        _ = RliosFilterProfiles("[]", sub.include ?? "", sub.exclude ?? "", &error)
        filterError = error?.localizedDescription
        if error != nil {
            // A broken expression keeps the filters saved before it, not none at all.
            let saved = store.db.subscriptions.first { $0.id == sub.id }
            sub.include = saved?.include
            sub.exclude = saved?.exclude
        }
        guard let before = read, var next = store.db.subscriptions.first(where: { $0.id == sub.id }) else { return }
        func keep<Value: Equatable>(_ field: WritableKeyPath<Subscription, Value>) {
            if sub[keyPath: field] != before[keyPath: field] { next[keyPath: field] = sub[keyPath: field] }
        }
        keep(\.name); keep(\.url); keep(\.sortRule); keep(\.include); keep(\.exclude); keep(\.ignoreFilters); keep(\.countries)
        keep(\.removeDuplicates); keep(\.removeInvalid); keep(\.showInfoCard); keep(\.timeoutSeconds); keep(\.userAgent)
        keep(\.updateMinutes); keep(\.allowInsecureRequests); keep(\.autoUpdate); keep(\.useRoute)
        let rerouted = next.route != nil && (sub.useRoute != false) != (before.useRoute != false)
        store.updateSubscription(next)
        read = sub
        if rerouted, store.selected?.group == next.id.uuidString { vpn.reload(store) }
    }

    static func size(_ bytes: Int64) -> String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .binary) }
}

/// Subscriptions refresh in the background too (RawlineMobile's SubscriptionScheduler), when iOS grants time.
enum SubscriptionRefresh {
    static let identifier = "app.rawline.ios.subscriptions"

    static func register() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { task in
            schedule()
            let work = Task { @MainActor in
                // The store the UI uses: a second one would overwrite its changes in profiles.json.
                let store = ProfileStore.shared
                store.reloadIfUnread()
                if !ProfileDatabase.unreadable { await store.autoUpdateSubscriptions() }
                task.setTaskCompleted(success: !Task.isCancelled)
            }
            task.expirationHandler = { work.cancel() }
        }
    }

    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 3 * 3600)
        try? BGTaskScheduler.shared.submit(request)
    }
}
