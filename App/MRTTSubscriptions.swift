import RawlineCore
import SwiftUI

/// MRTT subscriptions (RawlineMobile's QwdttAdmin.createSubscription / mrttSubscriptions): accesses of one or more
/// of your MRTT servers sold as one subscription with a shared expiry and device limit.
struct MRTTSubscriptionsView: View {
    let server: [String: String]
    @State private var subscriptions: [[String: Any]] = []
    @State private var loading = false
    @State private var message: String?
    @State private var creating = false

    var body: some View {
        List {
            Section {
                if subscriptions.isEmpty, !loading { Text("Подписок нет").foregroundStyle(.secondary) }
                ForEach(subscriptions.indices, id: \.self) { i in
                    let s = subscriptions[i]
                    let expires = (s["expires_at"] as? NSNumber)?.int64Value ?? 0
                    VStack(alignment: .leading, spacing: 2) {
                        Text(s["name"] as? String ?? "").strikethrough(!(s["enabled"] as? Bool ?? false))
                        Text("Узлов \((s["nodes"] as? [String])?.count ?? 1) · устройств \(s["devices"] as? Int ?? 0)/\(s["max_devices"] as? Int ?? 0)"
                             + (expires > 0 ? " · до " + Date(timeIntervalSince1970: TimeInterval(expires)).formatted(date: .abbreviated, time: .omitted) : ""))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            } footer: {
                if let message { Text(message) }
            }
            Section { Button("Новая подписка") { creating = true } }
        }
        .mobileForm()
        .navigationTitle("Подписки MRTT")
        .overlay { if loading { ProgressView() } }
        .refreshable { await load() }
        .task { await load() }
        .sheet(isPresented: $creating) {
            NavigationStack { MRTTSubscriptionCreateView(main: server) { creating = false; Task { await load() } } }
        }
    }

    private func load() async {
        loading = true
        let json = DeployStore.json(server)
        let result: Result<[[String: Any]], Error> = await Task.detached {
            var error: NSError?
            let raw = RliosAdminSubscriptions(json, &error)
            if let error { return .failure(error) }
            return .success((try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [[String: Any]] ?? [])
        }.value
        switch result {
        case .success(let list): subscriptions = list; message = nil
        case .failure(let error): message = error.localizedDescription
        }
        loading = false
    }
}

struct MRTTSubscriptionCreateView: View {
    let main: [String: String]
    let done: () -> Void
    @State private var name = ""
    @State private var provider = "vk"
    @State private var days = 30
    @State private var limit = 3
    /// Installed MRTT servers with an admin pin; the main one first.
    @State private var nodes: [[String: String]] = []
    @State private var chosen: Set<String> = []
    @State private var accesses: [String: [String]] = [:]
    @State private var picked: [String: Set<String>] = [:]
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Form {
            Section("Подписка") {
                TextField("Название", text: $name)
                Picker("Звонки", selection: $provider) {
                    Text("«Первый мессенджер Пашки»").tag("vk")
                    Text("«Мессенджер, который ловит даже на парковке»").tag("max")
                }
                Stepper("Дней: \(days == 0 ? "без срока" : "\(days)")", value: $days, in: 0...3650, step: days < 30 ? 1 : 30)
                Stepper("Устройств: \(limit)", value: $limit, in: 1...50)
            }
            ForEach(nodes, id: \.["id"]) { node in
                let id = node["id"] ?? ""
                let isMain = id == main["id"]
                Section {
                    if !isMain {
                        Toggle("Включить этот сервер", isOn: Binding(get: { chosen.contains(id) },
                                                                    set: { if $0 { chosen.insert(id) } else { chosen.remove(id) } }))
                    }
                    if isMain || chosen.contains(id) {
                        let list = accesses[id] ?? []
                        if list.isEmpty { Text("Нет доступов: создайте их в «Доступы и устройства»").font(.caption).foregroundStyle(.secondary) }
                        ForEach(list, id: \.self) { password in
                            Toggle(password, isOn: Binding(get: { picked[id]?.contains(password) ?? false },
                                                           set: { on in
                                                               var set = picked[id] ?? []
                                                               if on { set.insert(password) } else { set.remove(password) }
                                                               picked[id] = set
                                                           }))
                            .font(.caption.monospaced())
                        }
                    }
                } header: {
                    Text((isMain ? "Главный · " : "") + (node["name"].flatMap { $0.isEmpty ? nil : $0 } ?? node["host"] ?? ""))
                } footer: {
                    if isMain { Text("Главный сервер задаёт срок; остальные получают тот же срок и одноразовый токен допуска.") }
                }
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .mobileForm()
        .navigationTitle("Новая подписка")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Отмена") { done() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Создать") { Task { await create() } }.disabled(working || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .overlay { if working { ProgressView() } }
        .task { await loadNodes() }
    }

    private func loadNodes() async {
        let all = DeployStore.all().filter {
            $0["kind"] == "mrtt" && $0["installed"] == "true" && ($0["adminPin"] ?? "").hasPrefix("sha256/")
        }
        nodes = all.filter { $0["id"] == main["id"] } + all.filter { $0["id"] != main["id"] }
        for node in nodes {
            let json = DeployStore.json(node)
            let (list, failure): ([String], String?) = await Task.detached {
                var error: NSError?
                let raw = RliosAdminList(json, &error)
                if let error { return ([], error.localizedDescription) }
                let rows = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [[String: Any]] ?? []
                return (rows.compactMap { $0["password"] as? String }, nil)
            }.value
            accesses[node["id"] ?? ""] = list
            if let failure { error = "\(node["host"] ?? ""): \(failure)" }
        }
    }

    private func create() async {
        working = true
        error = nil
        let ids = nodes.compactMap { $0["id"] }.filter { $0 == main["id"] || chosen.contains($0) }
        let sources: [[String: Any]] = ids.compactMap { id in
            guard let node = nodes.first(where: { $0["id"] == id }),
                  let server = try? JSONSerialization.jsonObject(with: Data(DeployStore.json(node).utf8)) else { return nil }
            return ["server": server, "passwords": Array(picked[id] ?? []).sorted()]
        }
        let sourcesJSON = String(decoding: (try? JSONSerialization.data(withJSONObject: sources)) ?? Data("[]".utf8), as: UTF8.self)
        let (n, p, d, l) = (name, provider, days, limit)
        let failure: String? = await Task.detached {
            var error: NSError?
            _ = RliosAdminCreateSubscription(n, p, d, l, sourcesJSON, &error)
            return error?.localizedDescription
        }.value
        working = false
        if let failure { error = failure } else { done() }
    }
}
