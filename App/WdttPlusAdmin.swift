import RawlineCore
import SwiftUI

/// WDTT Plus server admin (RawlineMobile's WdttPlusAdmin screens): accesses with their links, device reset,
/// expiry, label, VK hashes, server settings and backups, through `wdtt-server admin` over SSH.
struct WdttPlusAdminView: View {
    let server: [String: String]
    @EnvironmentObject private var store: ProfileStore
    @State private var accesses: [[String: Any]] = []
    @State private var info: [String: Any] = [:]
    @State private var loading = false
    @State private var message: String?
    @State private var label = ""
    @State private var hashes = ""
    @State private var days = 30
    @State private var editing: Edit?
    @State private var qr: String?

    struct Edit: Identifiable {
        let password: String
        let field: String
        let title: String
        var value: String
        var id: String { password + field }
    }

    struct QRItem: Identifiable { let text: String; var id: String { text } }

    private var json: String { DeployStore.json(server) }

    var body: some View {
        List {
            accessSection
            createSection
            Section {
                NavigationLink("Настройки сервера") { WdttPlusSettingsView(server: server, info: info) }
                NavigationLink("Резервные копии") { WdttPlusBackupsView(server: server) }
            }
        }
        .mobileForm()
        .navigationTitle("WDTT Plus")
        .overlay { if loading { ProgressView() } }
        .refreshable { call {} }
        .task { call {} }
        .sheet(item: Binding(get: { qr.map { QRItem(text: $0) } }, set: { qr = $0?.text })) { item in
            if let image = QRCodes.make(item.text) {
                Image(uiImage: image).interpolation(.none).resizable().scaledToFit().padding(32)
                    .presentationDetents([.medium])
            }
        }
        .alert(editing?.title ?? "", isPresented: Binding(get: { editing != nil }, set: { if !$0 { editing = nil } })) {
            TextField("", text: Binding(get: { editing?.value ?? "" }, set: { editing?.value = $0 }))
            Button("Сохранить") {
                if let e = editing {
                    call { var err: NSError?; _ = RliosWdttPlusAdminSet(json, e.password, e.field, e.value, &err); if let err { throw err } }
                }
                editing = nil
            }
            Button("Отмена", role: .cancel) { editing = nil }
        }
    }

    private var accessSection: some View {
        Section {
            if accesses.isEmpty, !loading { Text("Доступов нет").foregroundStyle(.secondary) }
            ForEach(accesses.indices, id: \.self) { i in row(accesses[i]) }
        } footer: {
            if let message { Text(message) }
        }
    }

    private var createSection: some View {
        Section("Новый доступ") {
            TextField("Имя", text: $label)
            TextField("Хеши VK через запятую", text: $hashes).textInputAutocapitalization(.never).autocorrectionDisabled()
            Stepper("Дней: \(days == 0 ? "без срока" : "\(days)")", value: $days, in: 0...365, step: days < 30 ? 1 : 30)
            Button("Создать") { create() }.disabled(loading)
        }
    }

    private func create() {
        let (l, h, d, j) = (label, hashes, days, json)
        call { var e: NSError?; _ = RliosWdttPlusAdminCreate(j, l, h, d, "", &e); if let e { throw e } }
        label = ""
    }

    @ViewBuilder private func row(_ a: [String: Any]) -> some View {
        let password = a["password"] as? String ?? ""
        let title = (a["label"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? password
        let status = a["status"] as? String ?? ""
        let expires = (a["expires_at"] as? NSNumber)?.int64Value ?? 0
        let device = (a["device_name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (a["device_id"] as? String ?? "")
        let traffic = ((a["down_bytes"] as? NSNumber)?.int64Value ?? 0) + ((a["up_bytes"] as? NSNumber)?.int64Value ?? 0)
        let link = a["link"] as? String
        VStack(alignment: .leading, spacing: 2) {
            Text(title).strikethrough(status != "active")
            Text([Self.statusTitle(status), device.isEmpty ? "без устройства" : "устройство \(device.prefix(12))",
                  ByteCountFormatter.string(fromByteCount: traffic, countStyle: .binary),
                  expires > 0 ? "до " + Date(timeIntervalSince1970: TimeInterval(expires)).formatted(date: .abbreviated, time: .omitted) : "без срока"]
                .joined(separator: " · "))
                .font(.caption).foregroundStyle(.secondary)
        }
        .contextMenu {
            if let link {
                Button("Скопировать ссылку") { UIPasteboard.general.string = link }
                Button("Добавить профиль") { Task { await store.importText(link) } }
                Button("QR-код") { qr = link }
            }
            Button(status == "deactivated" ? "Включить" : "Отключить") {
                let command = status == "deactivated" ? "activate" : "deactivate"
                call { var e: NSError?; _ = RliosWdttPlusAdminAction(json, command, password, &e); if let e { throw e } }
            }
            if !device.isEmpty {
                Button("Отвязать устройство") {
                    call { var e: NSError?; _ = RliosWdttPlusAdminAction(json, "reset-device", password, &e); if let e { throw e } }
                }
            }
            Button("Имя…") { editing = Edit(password: password, field: "label", title: "Имя доступа", value: a["label"] as? String ?? "") }
            Button("Хеши VK…") { editing = Edit(password: password, field: "hash", title: "Хеши VK через запятую", value: a["vk_hash"] as? String ?? "") }
            Button("Срок…") { editing = Edit(password: password, field: "expiry", title: "Дней с сегодня (0 — без срока)", value: "30") }
            Button("Пароль…") { editing = Edit(password: password, field: "password", title: "Новый пароль доступа", value: "") }
            Button("Удалить", role: .destructive) {
                call { var e: NSError?; _ = RliosWdttPlusAdminAction(json, "delete", password, &e); if let e { throw e } }
            }
        }
    }

    static func statusTitle(_ status: String) -> String {
        switch status {
        case "active": return "активен"
        case "deactivated": return "отключён"
        case "broken": return "повреждён"
        default: return status.hasPrefix("expired") ? "истёк" : status
        }
    }

    private func call(_ action: @escaping () async throws -> Void) {
        loading = true
        let json = self.json
        Task.detached {
            var note: String?
            var list: [[String: Any]] = []
            var srv: [String: Any] = [:]
            do {
                try await action()
                var error: NSError?
                let raw = RliosWdttPlusAdminList(json, &error)
                if let error { throw error }
                let obj = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any] ?? [:]
                list = obj["passwords"] as? [[String: Any]] ?? []
                srv = obj["server"] as? [String: Any] ?? [:]
            } catch {
                note = error.localizedDescription
            }
            let (l, s, n) = (list, srv, note)
            await MainActor.run {
                if n == nil { accesses = l; info = s }
                message = n
                loading = false
            }
        }
    }
}

struct WdttPlusSettingsView: View {
    let server: [String: String]
    let info: [String: Any]
    @State private var dns = ""
    @State private var limit = 10
    @State private var ports = ""
    @State private var host = ""
    @State private var working = false
    @State private var message: String?

    var body: some View {
        Form {
            TextField("DNS через запятую", text: $dns).textInputAutocapitalization(.never).autocorrectionDisabled()
            Stepper("Лимит клиентов: \(limit)", value: $limit, in: 1...500)
            TextField("Порты по умолчанию (DTLS,WG,локальный)", text: $ports).keyboardType(.numbersAndPunctuation)
            TextField("Публичный адрес (пусто — авто)", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled()
            Section {
                Button("Сохранить") {
                    working = true
                    let (j, d, l, p, h) = (DeployStore.json(server), dns, limit, ports, host)
                    Task.detached {
                        var e: NSError?
                        _ = RliosWdttPlusAdminSettings(j, d, l, p, h, &e)
                        let text = e?.localizedDescription ?? "Сохранено"
                        await MainActor.run { message = text; working = false }
                    }
                }.disabled(working)
            } footer: { if let message { Text(message) } }
        }
        .mobileForm()
        .navigationTitle("Настройки сервера")
        .onAppear {
            dns = (info["dns"] as? String) ?? ((info["dns"] as? [String])?.joined(separator: ",") ?? "")
            limit = (info["limit"] as? Int) ?? (info["max_clients"] as? Int) ?? 10
            ports = info["default_ports"] as? String ?? "56000,56001,9000"
            let ip = info["public_ip"] as? String ?? ""
            host = ip == "auto" ? "" : ip
        }
    }
}

struct WdttPlusBackupsView: View {
    let server: [String: String]
    @State private var status: [String: Any] = [:]
    @State private var working = false
    @State private var message: String?
    @State private var enabled = true
    @State private var interval = 24
    @State private var retention = 7

    var body: some View {
        List {
            Section("Автоматически") {
                Toggle("Включены", isOn: $enabled)
                Stepper("Каждые \(interval) ч", value: $interval, in: 6...168, step: 6)
                Stepper("Хранить: \(retention)", value: $retention, in: 2...90)
                Button("Применить") { run("configure") }
            }
            Section {
                ForEach(backups.indices, id: \.self) { i in
                    let b = backups[i]
                    let id = b["id"] as? String ?? ""
                    VStack(alignment: .leading) {
                        Text(id).font(.caption.monospaced())
                        Text(Self.details(b)).font(.caption2).foregroundStyle(.secondary)
                    }
                    .contextMenu {
                        Button("Проверить") { run("verify", id: id) }
                        Button("Удалить", role: .destructive) { run("delete", id: id) }
                    }
                }
                Button("Создать копию сейчас") { run("create") }
            } header: {
                Text("Копии")
            } footer: {
                if let message { Text(message) }
            }
        }
        .mobileForm()
        .navigationTitle("Резервные копии")
        .overlay { if working { ProgressView() } }
        .disabled(working)
        .task { run("status") }
    }

    static func details(_ b: [String: Any]) -> String {
        var parts: [String] = []
        if let reason = b["reason"] as? String { parts.append(reason) }
        if let created = b["created_at"] { parts.append("\(created)") }
        if b["verified"] as? Bool == true { parts.append("проверена") }
        return parts.joined(separator: " · ")
    }

    private var backups: [[String: Any]] { status["backups"] as? [[String: Any]] ?? [] }

    private func run(_ op: String, id: String = "") {
        working = true
        let (j, e, i, r) = (DeployStore.json(server), enabled, interval, retention)
        Task.detached {
            var error: NSError?
            let raw = RliosWdttPlusAdminBackups(j, op, id, e, i, r, &error)
            let obj = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any]
            let note = error?.localizedDescription ?? (op == "verify" ? "Копия проверена" : nil)
            await MainActor.run {
                if let obj, op != "verify" {
                    status = obj
                    if let v = obj["enabled"] as? Bool { enabled = v }
                    if let v = obj["interval_hours"] as? Int { interval = v }
                    if let v = obj["retention"] as? Int { retention = v }
                }
                message = note
                working = false
                if op == "verify" { run("status") }
            }
        }
    }
}
