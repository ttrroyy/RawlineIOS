import RawlineCore
import SwiftUI
import UIKit

/// Servers the app installs over SSH (RawlineMobile's deploy screens). The engine is Go (rlios deploy*.go);
/// the saved servers, SSH passwords and keys included, live in one Keychain item on this device only.
enum DeployStore {
    private static let account = "deploy-servers"

    static func all() -> [[String: String]] { read() ?? [] }

    /// nil when the Keychain would not give the list: it may well hold servers, so nothing is written over it.
    private static func read() -> [[String: String]]? {
        let (data, status) = KeychainItem.read(account)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let data else { return nil }
        return try? JSONDecoder().decode([[String: String]].self, from: data)
    }

    /// Changes the saved list; the words for a failure, nil when it is saved.
    @discardableResult
    private static func change(_ edit: (inout [[String: String]]) -> Void) -> String? {
        guard var list = read() else {
            let status = KeychainItem.read(account).1
            return KeychainItem.failure(status == errSecSuccess ? errSecDecode : status)
        }
        edit(&list)
        guard let data = try? JSONEncoder().encode(list) else { return KeychainItem.failure(errSecParam) }
        let status = KeychainItem.store(data, account: account)
        return status == errSecSuccess ? nil : KeychainItem.failure(status)
    }

    @discardableResult
    static func save(_ server: [String: String]) -> String? {
        change { list in
            list.removeAll { $0["id"] == server["id"] }
            list.append(server)
        }
    }

    @discardableResult
    static func remove(_ id: String) -> String? { change { $0.removeAll { $0["id"] == id } } }

    static func json(_ server: [String: String]) -> String {
        (try? String(decoding: JSONEncoder().encode(server), as: UTF8.self)) ?? "{}"
    }

    static func parse(_ json: String) -> [String: String]? {
        try? JSONDecoder().decode([String: String].self, from: Data(json.utf8))
    }

    static let kinds: [(String, String)] = [("qwdtt", "qWDTT"), ("csqtt", "CSQTT"), ("mrtt", "MRTT"),
                                            ("freeturn", "FreeTurn"), ("olcrtc", "olcRTC"), ("wdttplus", "WDTT Plus")]
    static func title(_ kind: String) -> String { kinds.first { $0.0 == kind }?.1 ?? kind }
}

struct DeployListView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var servers: [[String: String]] = []
    @State private var created: [String: String]?

    var body: some View {
        List {
            if servers.isEmpty {
                Text("Установите свой сервер на VPS по SSH: приложение скачает официальный установщик протокола, проверит его контрольную сумму и выдаст ссылку для профиля.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(servers, id: \.["id"]) { server in
                NavigationLink {
                    DeployEditorView(server: server, onChange: reload)
                } label: {
                    VStack(alignment: .leading) {
                        Text(server["name"].flatMap { $0.isEmpty ? nil : $0 } ?? server["host"] ?? "")
                        Text("\(DeployStore.title(server["kind"] ?? "")) · \(server["host"] ?? "") · \(server["installed"] == "true" ? "установлен" : "не установлен")")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .onDelete { offsets in
                for i in offsets { DeployStore.remove(servers[i]["id"] ?? "") }
                reload()
            }
        }
        .mobileForm()
        .navigationTitle("Мои серверы")
        .toolbar {
            Menu {
                ForEach(DeployStore.kinds, id: \.0) { kind in
                    Button(kind.1) { created = DeployStore.parse(RliosDeployNewServer(kind.0)) }
                }
            } label: { Image(systemName: "plus") }
        }
        .sheet(item: Binding(get: { created.map(IdentifiedServer.init) }, set: { created = $0?.server }), onDismiss: reload) { item in
            NavigationStack {
                DeployEditorView(server: item.server, onChange: reload)
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Закрыть") { created = nil } } }
            }
            .environmentObject(store)
        }
        .onAppear(perform: reload)
    }

    private func reload() { servers = DeployStore.all() }
}

private struct IdentifiedServer: Identifiable, Hashable {
    let server: [String: String]
    var id: String { server["id"] ?? "" }
}

struct DeployEditorView: View {
    @State var server: [String: String]
    let onChange: () -> Void
    @State private var message: String?
    @State private var run: DeployRunner?
    @State private var confirmRemove = false
    @EnvironmentObject private var store: ProfileStore

    private var kind: String { server["kind"] ?? "" }

    private func field(_ key: String) -> Binding<String> {
        Binding(get: { server[key] ?? "" }, set: { server[key] = $0 })
    }

    private func toggle(_ key: String) -> Binding<Bool> {
        Binding(get: { server[key] == "true" }, set: { server[key] = $0 ? "true" : "false" })
    }

    var body: some View {
        Form {
            Section("Сервер") {
                TextField("Название", text: field("name"))
                TextField("IP или домен", text: field("host")).textInputAutocapitalization(.never).autocorrectionDisabled()
                TextField("Логин SSH", text: field("user")).textInputAutocapitalization(.never).autocorrectionDisabled()
                ChoiceRow("Вход", selection: field("auth"), options: [(Text("Пароль"), "password"), (Text("Ключ"), "key")])
                if server["auth"] == "key" {
                    TextField("Закрытый ключ (PEM / OpenSSH)", text: field("key"), axis: .vertical)
                        .lineLimit(3...8).font(.system(.caption, design: .monospaced)).textInputAutocapitalization(.never)
                    SecureField("Пароль ключа (если есть)", text: field("keyPassword"))
                } else {
                    SecureField("Пароль SSH", text: field("sshPassword"))
                }
                SecureField("Пароль sudo (если не root и отличается)", text: field("sudoPassword"))
                if let fingerprint = server["hostKey"], !fingerprint.isEmpty {
                    LabeledContent("Ключ хоста", value: fingerprint).font(.caption)
                }
            }
            protocolSection
            if kind != "olcrtc" {
                Section {
                    Toggle("Задать порты вручную", isOn: toggle("manualPorts"))
                    if server["manualPorts"] == "true" {
                        ForEach(portKeys, id: \.0) { key, title in
                            TextField(title, text: field(key)).keyboardType(.numberPad)
                        }
                    }
                } footer: {
                    Text("Автоматически: порты установщика по умолчанию, сдвинутые, если на этом VPS уже есть другой ваш сервер.")
                }
            }
            if let config = server["config"], !config.isEmpty {
                Section("Ссылка для профиля") {
                    Text(config).font(.caption.monospaced()).textSelection(.enabled).lineLimit(4)
                    Button("Скопировать") { UIPasteboard.general.string = config }
                    Button("Добавить профиль") { Task { await store.importText(config) } }
                    if let qr = QRCodes.make(config) {
                        Image(uiImage: qr).interpolation(.none).resizable().scaledToFit().frame(maxWidth: 240)
                            .frame(maxWidth: .infinity)
                    }
                }
            }
            if ["qwdtt", "mrtt"].contains(kind), server["installed"] == "true", (server["adminPin"] ?? "").hasPrefix("sha256/") {
                Section {
                    NavigationLink("Доступы и устройства") { AdminAccessView(server: server) }
                    if kind == "mrtt" {
                        NavigationLink("Подписки (несколько узлов)") { MRTTSubscriptionsView(server: server) }
                    }
                }
            }
            if kind == "wdttplus", server["installed"] == "true" {
                Section {
                    NavigationLink("Доступы WDTT Plus") { WdttPlusAdminView(server: server) }
                }
            }
            if kind == "freeturn", server["installed"] == "true" {
                Section {
                    NavigationLink("Клиенты FreeTurn") { FreeturnClientsView(server: server) }
                }
            }
            Section {
                Button("Сохранить") { save() }
                Button(kind == "wdttplus" ? "Подключить установленный сервер"
                       : server["installed"] == "true" ? "Переустановить" : "Установить") { start(uninstall: false) }
                    .disabled(DeployRunner.active)
                if server["installed"] == "true", kind != "wdttplus" {
                    Button("Удалить с VPS", role: .destructive) { confirmRemove = true }.disabled(DeployRunner.active)
                }
            } footer: {
                if let message { Text(message).foregroundStyle(.red) }
            }
        }
        .mobileForm()
        .navigationTitle(DeployStore.title(kind))
        .confirmationDialog("Удалить сервис с VPS?", isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Удалить", role: .destructive) { start(uninstall: true) }
        }
        .sheet(item: $run, onDismiss: { onChange() }) { runner in
            DeployRunView(runner: runner) { saved in
                if let saved { server = saved }
            }
            .environmentObject(store)
        }
    }

    private var portKeys: [(String, String)] {
        var keys = [("sshPort", "Порт SSH"), ("peerPort", "Порт туннеля")]
        switch kind {
        case "qwdtt": keys += [("wgPort", "WireGuard"), ("rawPort", "RAW"), ("directPort", "Direct"), ("adminPort", "Админ-панель")]
        case "wdttplus": keys += [("wgPort", "WireGuard"), ("localPort", "Локальный")]
        case "freeturn": keys += [("wgPort", "WireGuard")]
        case "mrtt": keys += [("adminPort", "API"), ("mrttRawPort", "RAW (UDP)")]
        default: keys += [("webPort", "Панель")]
        }
        return keys
    }

    @ViewBuilder private var protocolSection: some View {
        switch kind {
        case "qwdtt":
            Section("qWDTT") {
                SecureField("Пароль туннеля", text: field("password"))
                TextField("Telegram ID администратора (необязательно)", text: field("adminId")).keyboardType(.numberPad)
                SecureField("Токен Telegram-бота (необязательно)", text: field("botToken"))
                TextField("DNS 1", text: field("dns1")).keyboardType(.decimalPad)
                TextField("DNS 2", text: field("dns2")).keyboardType(.decimalPad)
            }
        case "csqtt":
            Section("CSQTT") {
                SecureField("Пароль туннеля (16 букв и цифр)", text: field("password"))
                TextField("Логин панели", text: field("webUser")).textInputAutocapitalization(.never)
                SecureField("Пароль панели", text: field("webPassword"))
                Toggle("Docker", isOn: toggle("docker"))
            }
        case "mrtt":
            Section {
                TextField("Домен MDTT (необязательно)", text: field("mdttDomain")).textInputAutocapitalization(.never)
                TextField("DNS 1", text: field("dns1")).keyboardType(.decimalPad)
                TextField("DNS 2", text: field("dns2")).keyboardType(.decimalPad)
                Toggle("Docker", isOn: toggle("docker"))
            } header: { Text("MRTT") } footer: {
                Text("После установки конфиги создаются на сервере — в разделе «Доступы» этого сервера.")
            }
        case "freeturn":
            Section("FreeTurn") {
                ChoiceRow("Способ", selection: field("ftMethod"), options: [(Text(verbatim: "Docker"), "docker"), (Text(verbatim: "systemd"), "systemd")])
                ChoiceRow("VPN за реле", selection: field("ftBackend"), options: [(Text("Новый WireGuard"), "new"), (Text("Внешний"), "external")])
                if server["ftBackend"] == "external" {
                    TextField("Адрес VPN (хост:порт)", text: field("ftConnect")).textInputAutocapitalization(.never)
                    ChoiceRow("Режим", selection: field("ftMode"), options: [(Text(verbatim: "UDP"), "udp"), (Text(verbatim: "TCP"), "tcp")])
                }
                TextField("Профиль обфускации", text: field("ftObf")).textInputAutocapitalization(.never)
            }
        case "olcrtc":
            Section("olcRTC") {
                ChoiceRow("Сервис", selection: field("olcService"), options: [(Text(verbatim: "Jitsi"), ""), (Text("«Первый мессенджер Пашки» Teams"), "vkteams")])
                TextField(server["olcService"] == "vkteams" ? "Приглашение «Первый мессенджер Пашки» Teams (необязательно)" : "Комната Jitsi (https://…)",
                          text: field("olcRoom")).textInputAutocapitalization(.never)
            }
        case "wdttplus":
            Section {
                SecureField("Главный пароль", text: field("password"))
                TextField("DNS через запятую", text: field("dns")).textInputAutocapitalization(.never)
            } header: { Text("WDTT Plus") } footer: {
                Text("Установка WDTT Plus с iOS пока недоступна: её проверки сохранности клиентов ещё не перенесены.")
            }
        default:
            EmptyView()
        }
    }

    private func save() {
        var error: NSError?
        if !RliosDeployValidate(DeployStore.json(server), false, &error) {
            message = error?.localizedDescription
            return
        }
        message = DeployStore.save(server)
        onChange()
    }

    private func start(uninstall: Bool) {
        var error: NSError?
        if !RliosDeployValidate(DeployStore.json(server), !uninstall, &error) {
            message = error?.localizedDescription
            return
        }
        // Without a place for the host key, tokens and link the install would be lost to the app.
        message = DeployStore.save(server)
        if message != nil { return }
        let runner = DeployRunner()
        let saved = "[" + DeployStore.all().map(DeployStore.json).joined(separator: ",") + "]"
        if !RliosDeployStart(DeployStore.json(server), saved, uninstall, runner, &error) {
            message = error?.localizedDescription
            return
        }
        runner.begin()
        run = runner
    }
}

/// rlios.DeployListener: the operation's state for the sheet.
@MainActor
final class DeployRunner: NSObject, ObservableObject, Identifiable, RliosDeployListenerProtocol {
    static var active = false
    let id = UUID()
    @Published var percent = 0
    @Published var step = "Подключение"
    @Published var logs = ""
    @Published var trust: String?
    @Published var question: (title: String, message: String, options: [String])?
    @Published var finished = false
    @Published var error: String?
    @Published var config = ""
    @Published var server: [String: String]?
    private var background = UIBackgroundTaskIdentifier.invalid

    /// The screen stays on while the installer runs, and a short trip to another app does not cut the SSH session.
    func begin() {
        DeployRunner.active = true
        UIApplication.shared.isIdleTimerDisabled = true
        background = UIApplication.shared.beginBackgroundTask(withName: "deploy") { [weak self] in
            MainActor.assumeIsolated { self?.endBackground() }
        }
    }

    private func endBackground() {
        guard background != .invalid else { return }
        UIApplication.shared.endBackgroundTask(background)
        background = .invalid
    }

    nonisolated func progress(_ percent: Int, step: String?) {
        let step = step ?? ""
        Task { @MainActor in self.percent = percent; self.step = step }
    }

    nonisolated func log(_ line: String?) {
        let line = line ?? ""
        Task { @MainActor in
            self.logs += line + "\n"
            if self.logs.utf8.count > 200_000 { self.logs = String(self.logs.suffix(50_000)) }
        }
    }

    nonisolated func trust(_ fingerprint: String?) {
        let fingerprint = fingerprint ?? ""
        Task { @MainActor in self.trust = fingerprint }
    }

    nonisolated func question(_ title: String?, message: String?, optionsJSON: String?) {
        let options = (try? JSONDecoder().decode([String].self, from: Data((optionsJSON ?? "[]").utf8))) ?? []
        let title = title ?? "", message = message ?? ""
        Task { @MainActor in self.question = (title, message, options) }
    }

    nonisolated func finished(_ serverJSON: String?, config: String?, errorText: String?) {
        let server = DeployStore.parse(serverJSON ?? "")
        let config = config ?? "", errorText = errorText ?? ""
        Task { @MainActor in
            // The run's server holds what it learnt: the host key, the ports it chose, the link.
            let unsaved = server.flatMap { DeployStore.save($0) }
            self.server = server
            self.config = config
            self.error = errorText.isEmpty ? unsaved : errorText
            if errorText.isEmpty { self.percent = 100 }
            self.finished = true
            self.trust = nil
            self.question = nil
            DeployRunner.active = false
            UIApplication.shared.isIdleTimerDisabled = false
            self.endBackground()
        }
    }
}

struct DeployRunView: View {
    @ObservedObject var runner: DeployRunner
    let onClose: ([String: String]?) -> Void
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var store: ProfileStore

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                ProgressView(value: Double(runner.percent), total: 100)
                Text(runner.step).font(.headline)
                if let error = runner.error {
                    Text(error).foregroundStyle(.red).textSelection(.enabled)
                }
                if !runner.config.isEmpty {
                    Text(runner.config).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
                    HStack {
                        Button("Скопировать ссылку") { UIPasteboard.general.string = runner.config }
                        Button("Добавить профиль") { Task { await store.importText(runner.config) } }
                    }
                }
                ScrollViewReader { proxy in
                    ScrollView {
                        Text(runner.logs).font(.caption2.monospaced()).frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                        Color.clear.frame(height: 1).id("end")
                    }
                    .onChange(of: runner.logs) { _ in proxy.scrollTo("end") }
                }
            }
            .padding()
            .navigationTitle("Сервер")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if runner.finished {
                        Button("Готово") { onClose(runner.server); dismiss() }
                    } else {
                        Button("Остановить", role: .destructive) { RliosDeployCancel() }
                    }
                }
            }
            .interactiveDismissDisabled(!runner.finished)
            // A finished run closed with a swipe hands back what it learnt too (host key, PIN, config),
            // or the next "Сохранить" would write the old server over it.
            .onDisappear { if runner.finished { onClose(runner.server) } }
            .alert("Новый SSH-сервер", isPresented: Binding(get: { runner.trust != nil }, set: {
                // Closed without a button (a tap beside it): the run waits for an answer, it gets "no".
                if !$0, runner.trust != nil { RliosDeployApproveHost(false); runner.trust = nil }
            })) {
                Button("Доверять") { RliosDeployApproveHost(true); runner.trust = nil }
                Button("Отмена", role: .cancel) { RliosDeployApproveHost(false); runner.trust = nil }
            } message: {
                Text("Сверьте отпечаток ключа сервера с тем, что показывает ваш хостинг:\n\(runner.trust ?? "")")
            }
            .confirmationDialog(runner.question?.title ?? "", isPresented: Binding(get: { runner.question != nil },
                                                                                set: {
                // Closed without a button (a tap beside it on iPad): the run waits in ask(), it gets "Отмена".
                if !$0, runner.question != nil { RliosDeployAnswer(-1); runner.question = nil }
            }),
                                titleVisibility: .visible) {
                ForEach(Array((runner.question?.options ?? []).enumerated()), id: \.offset) { index, option in
                    Button(option) { RliosDeployAnswer(index); runner.question = nil }
                }
                Button("Отмена", role: .cancel) { RliosDeployAnswer(-1); runner.question = nil }
            } message: {
                Text(runner.question?.message ?? "")
            }
        }
    }
}

struct FreeturnClientsView: View {
    let server: [String: String]
    @State private var clients: [[String: Any]] = []
    @State private var loading = false
    @State private var message: String?
    @State private var newName = ""

    var body: some View {
        List {
            Section {
                ForEach(clients.indices, id: \.self) { i in
                    let name = clients[i]["name"] as? String ?? ""
                    HStack {
                        VStack(alignment: .leading) {
                            Text(name + ((clients[i]["self"] as? Bool) == true ? " (вы)" : ""))
                            Text(clients[i]["ip"] as? String ?? "").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Ссылка") { call { UIPasteboard.general.string = try link(name) } }
                    }
                    .swipeActions {
                        if (clients[i]["self"] as? Bool) != true {
                            Button("Удалить", role: .destructive) { call { try remove(name) } }
                        }
                    }
                }
            } footer: {
                if let message { Text(message) }
            }
            Section("Новый клиент") {
                TextField("Имя", text: $newName).textInputAutocapitalization(.never)
                Button("Добавить и скопировать ссылку") {
                    let name = newName
                    call { UIPasteboard.general.string = try add(name) }
                }.disabled(newName.isEmpty || loading)
            }
        }
        .mobileForm()
        .navigationTitle("Клиенты FreeTurn")
        .overlay { if loading { ProgressView() } }
        .task { call {} }
    }

    private var json: String { DeployStore.json(server) }

    private func link(_ name: String) throws -> String {
        var error: NSError?
        let value = RliosFreeturnClientLink(json, name, &error)
        if let error { throw error }
        return value
    }

    private func add(_ name: String) throws -> String {
        var error: NSError?
        let value = RliosFreeturnAddClient(json, name, &error)
        if let error { throw error }
        return value
    }

    private func remove(_ name: String) throws {
        var error: NSError?
        _ = RliosFreeturnRemoveClient(json, name, &error)
        if let error { throw error }
    }

    /// Runs an SSH call off the main thread, then reloads the list.
    private func call(_ action: @escaping () throws -> Void) {
        loading = true
        let json = self.json
        Task.detached {
            var text: String?
            // nil when the request failed: the list on screen stays as it was.
            var list: [[String: Any]]?
            do {
                try action()
                var error: NSError?
                let raw = RliosFreeturnClients(json, &error)
                if let error { throw error }
                list = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [[String: Any]] ?? []
            } catch {
                text = error.localizedDescription
            }
            let result = list, note = text
            await MainActor.run {
                if let result { clients = result }
                message = note
                loading = false
            }
        }
    }
}

/// The qWDTT / MRTT admin panel (RawlineMobile's QwdttAdmin): access passwords with device limits, expiry,
/// traffic and bound devices; a qWDTT access gives its qwdtt:// link.
struct AdminAccessView: View {
    let server: [String: String]
    @State private var accesses: [[String: Any]] = []
    @State private var loading = false
    @State private var message: String?
    @State private var label = ""
    @State private var hashes = ""
    @State private var days = 30
    @State private var devices = 1

    private var isMRTT: Bool { server["kind"] == "mrtt" }

    var body: some View {
        List {
            Section {
                ForEach(accesses.indices, id: \.self) { i in
                    row(accesses[i])
                }
            } footer: {
                if let message { Text(message) }
            }
            Section("Новый доступ") {
                TextField("Имя", text: $label)
                if !isMRTT {
                    TextField("Хеши «Первый мессенджер Пашки» через запятую", text: $hashes)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Stepper("Дней: \(days == 0 ? "без срока" : "\(days)")", value: $days, in: 0...3650, step: days < 30 ? 1 : 30)
                Stepper("Устройств: \(devices)", value: $devices, in: 1...50)
                Button("Создать") {
                    let (l, h, d, n) = (label, hashes, days, devices)
                    call {
                        var error: NSError?
                        let out = RliosAdminCreate(json, l, h, d, n, &error)
                        if let error { throw error }
                        if let link = Self.decode(out)?["link"] as? String, !link.isEmpty { await MainActor.run { UIPasteboard.general.string = link } }
                        await MainActor.run { label = "" }
                    }
                }.disabled(loading || (!isMRTT && hashes.isEmpty))
            }
        }
        .mobileForm()
        .navigationTitle("Доступы")
        .overlay { if loading { ProgressView() } }
        .refreshable { call {} }
        .task { call {} }
    }

    @ViewBuilder private func row(_ a: [String: Any]) -> some View {
        let password = a["password"] as? String ?? ""
        let title = (a["label"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? password
        let off = a["is_deactivated"] as? Bool ?? false
        let expires = (a["expires_at"] as? NSNumber)?.int64Value ?? 0
        let devicesUsed = (a["device_ids"] as? [String])?.count ?? 0
        let traffic = ((a["down_bytes"] as? NSNumber)?.int64Value ?? 0) + ((a["up_bytes"] as? NSNumber)?.int64Value ?? 0)
        VStack(alignment: .leading, spacing: 2) {
            Text(title).strikethrough(off)
            Text("Устройств \(devicesUsed)/\(a["max_devices"] as? Int ?? 1) · \(ByteCountFormatter.string(fromByteCount: traffic, countStyle: .binary))"
                 + (expires > 0 ? " · до " + Date(timeIntervalSince1970: TimeInterval(expires)).formatted(date: .abbreviated, time: .omitted) : ""))
                .font(.caption).foregroundStyle(.secondary)
        }
        .contextMenu {
            if let link = a["link"] as? String, !link.isEmpty {
                Button { UIPasteboard.general.string = link } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
            }
            Button(off ? "Включить" : "Выключить") {
                call {
                    var error: NSError?
                    _ = RliosAdminSetActive(json, password, off, &error)
                    if let error { throw error }
                }
            }
            Button("Продлить на 30 дней") {
                call {
                    var error: NSError?
                    _ = RliosAdminUpdate(json, password, #"{"days":30}"#, &error)
                    if let error { throw error }
                }
            }
            ForEach(a["device_ids"] as? [String] ?? [], id: \.self) { device in
                Button("Отвязать \(device.prefix(8))…") {
                    call {
                        var error: NSError?
                        _ = RliosAdminUnbind(json, password, device, &error)
                        if let error { throw error }
                    }
                }
            }
            Button("Удалить", role: .destructive) {
                call {
                    var error: NSError?
                    _ = RliosAdminDelete(json, password, &error)
                    if let error { throw error }
                }
            }
        }
    }

    private var json: String { DeployStore.json(server) }

    static func decode(_ text: String) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any]
    }

    /// Runs an admin call off the main thread, then reloads the list.
    private func call(_ action: @escaping () async throws -> Void) {
        loading = true
        let json = self.json
        Task.detached {
            var text: String?
            // nil when the request failed: the list on screen stays as it was.
            var list: [[String: Any]]?
            do {
                try await action()
                var error: NSError?
                let raw = RliosAdminList(json, &error)
                if let error { throw error }
                list = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [[String: Any]] ?? []
            } catch {
                text = error.localizedDescription
            }
            let result = list, note = text
            await MainActor.run {
                if let result { accesses = result }
                message = note
                loading = false
            }
        }
    }
}
