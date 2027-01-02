import RawlineCore
import SwiftUI

/// The compound test (RawlineMobile's CompoundTestDialog and TestSession.runCompound): the URL test, the services, the
/// speed; each step takes only the servers the one before passed.
@MainActor
final class CompoundTest: ObservableObject {
    struct Plan {
        var url = true
        var removeUnavailable = false
        var services = true
        var speed = false
        var ids: [String] = []
    }

    struct Row: Identifiable {
        let id: UUID
        let name: String
        var latency: Int?
        var services: Bool?
        var speed = ""
    }

    /// The core's checks (internal/servicecheck), as it names them.
    static let services: [(id: String, name: String)] = [
        ("telegram_web", "Telegram Web"), ("discord_web", "Discord Web"), ("reddit_web", "Reddit"),
        ("signal_web", "Signal"), ("instagram_web", "Instagram"), ("facebook_web", "Facebook"), ("x_web", "X"),
        ("whatsapp_web", "WhatsApp"), ("linkedin_web", "LinkedIn"), ("viber_web", "Viber"),
        ("youtube_web", "YouTube"), ("github_web", "GitHub"), ("twitch_web", "Twitch"),
        ("wikipedia_reading", "Wikipedia"), ("bbc_web", "BBC"), ("dw_web", "Deutsche Welle"),
        ("medium_web", "Medium"), ("soundcloud_web", "SoundCloud"), ("proton_web", "Proton"),
        ("cloudflare_transfer", "HTTPS transfer — Cloudflare"), ("chatgpt", "ChatGPT"), ("claude", "Claude"),
        ("gemini", "Gemini"), ("copilot", "Copilot"), ("netflix", "Netflix"), ("youtube_premium", "YouTube Premium"),
        ("spotify", "Spotify"), ("prime_video", "Prime Video"), ("tiktok", "TikTok"),
        ("google_search", "Google Search"), ("wikipedia", "Wikipedia editing"), ("steam", "Steam store"),
    ]
    /// The service step's most servers, as on Android.
    private static let serviceMost = 100

    @Published private(set) var rows: [Row] = []
    @Published private(set) var step = ""
    @Published private(set) var log: [String] = []
    @Published private(set) var running = false
    private var task: Task<Void, Never>?
    private var callback: AnyObject?

    func start(_ profiles: [StoredProfile], plan: Plan, store: ProfileStore) {
        guard !running else { return }
        running = true
        log = []
        rows = []
        task = Task {
            await run(profiles, plan: plan, store: store)
            step = ""
            running = false
            callback = nil
        }
    }

    func stop() {
        guard running else { return }
        task?.cancel()
        RliosStopURLTests()
    }

    private func run(_ profiles: [StoredProfile], plan: Plan, store: ProfileStore) async {
        var passed = profiles.filter { $0.supported && !ProfileStore.busy($0, ping: plan.url) }
        if passed.count < profiles.count {
            log.append(String(localized: "Пропущено серверов: \(profiles.count - passed.count) (не запускаются здесь или заняты туннелем)"))
        }
        var gone: Set<UUID> = []
        if plan.url, !passed.isEmpty {
            step = String(localized: "Тест задержки")
            let whole = await store.testAndWait(passed)
            let working = passed.filter { (store.latency[$0.id] ?? -1) > 0 }
            log.append(String(localized: "Тест задержки прошли \(working.count) из \(passed.count)"))
            // Stopped halfway, or nothing answered (no network): no verdict to delete by.
            if plan.removeUnavailable, whole, !Task.isCancelled, !working.isEmpty {
                gone = Set(passed.filter { store.latency[$0.id] == -1 && $0.type != "urltest" && $0.type != "fullconfig" && $0.local != true }.map(\.id))
            }
            passed = working.sorted { (store.latency[$0.id] ?? .max) < (store.latency[$1.id] ?? .max) }
            guard whole else { return }
        }
        rows = passed.map { Row(id: $0.id, name: $0.name, latency: plan.url ? store.latency[$0.id] : nil) }
        if plan.services, !Task.isCancelled, !passed.isEmpty {
            step = String(localized: "Проверка сервисов")
            if passed.count > Self.serviceMost {
                log.append(String(localized: "К проверке сервисов переходят только \(Self.serviceMost) самых быстрых из \(passed.count)"))
                passed = Array(passed.prefix(Self.serviceMost))
            }
            let (wanted, tested) = (Set(plan.ids), passed)
            let json = await Self.json(tested)
            let error = await wait { finish in
                let callback = CompoundServiceCallback(onResult: { [weak self] index, open in
                    guard tested.indices.contains(index) else { return }
                    self?.set(tested[index].id) { $0.services = wanted.isSubset(of: open) }
                }, onDone: { finish("") })
                self.callback = callback
                let (settings, ids) = (store.settings.json, plan.ids.joined(separator: ","))
                return {
                    var error: NSError?
                    return RliosServiceTestOnly(json, settings, ids, callback, &error) ? nil : error?.localizedDescription ?? "?"
                }
            }
            if !error.isEmpty { log.append(error) }
            let reached = Set(rows.filter { $0.services == true }.map(\.id))
            log.append(String(localized: "Выбранные сервисы доступны через \(reached.count) из \(passed.count)"))
            passed = passed.filter { reached.contains($0.id) }
        }
        if plan.speed, !Task.isCancelled, !passed.isEmpty {
            step = String(localized: "Тест скорости")
            let tested = passed
            let json = await Self.json(tested)
            let error = await wait { finish in
                let callback = CompoundSpeedCallback(onResult: { [weak self] index, download, failure in
                    guard tested.indices.contains(index) else { return }
                    let text = failure.isEmpty ? "↓ " + download : "✕"
                    self?.set(tested[index].id) { $0.speed = text }
                    if failure.isEmpty { store.show(text, for: tested[index].id) }
                }, onDone: { finish("") })
                self.callback = callback
                let settings = store.settings.json
                return {
                    var error: NSError?
                    return RliosSpeedTest(json, settings, false, callback, &error) ? nil : error?.localizedDescription ?? "?"
                }
            }
            if !error.isEmpty { log.append(error) }
        }
        if !gone.isEmpty, !Task.isCancelled {
            log.append(String(localized: "Удалено недоступных: \(store.remove(gone))"))
        }
        log.append(Task.isCancelled ? String(localized: "Тест остановлен") : String(localized: "Комплексный тест завершён"))
    }

    /// The end of a wait, which may come from the callback and from a failed start.
    @MainActor
    private final class End {
        private var continuation: CheckedContinuation<String, Never>?
        init(_ continuation: CheckedContinuation<String, Never>) { self.continuation = continuation }
        func finish(_ text: String) {
            continuation?.resume(returning: text)
            continuation = nil
        }
    }

    private func set(_ id: UUID, _ change: (inout Row) -> Void) {
        guard let i = rows.firstIndex(where: { $0.id == id }) else { return }
        change(&rows[i])
    }

    private static func json(_ list: [StoredProfile]) async -> String { "[" + (await VPNController.testJSON(list)).joined(separator: ",") + "]" }

    /// Runs one of the core's tests off the main thread and waits for its end; the error it could not start with.
    /// `prepare` makes the callback, which ends the wait through its argument, and returns the start.
    private func wait(_ prepare: (@escaping @MainActor (String) -> Void) -> () -> String?) async -> String {
        await withCheckedContinuation { continuation in
            let end = End(continuation)
            let finish: @MainActor (String) -> Void = { end.finish($0) }
            let begin = prepare(finish)
            Task.detached {
                if let error = begin() { await finish(error) }
            }
        }
    }
}

/// rlios.ServiceTestCallback for several servers: the services each opened.
private final class CompoundServiceCallback: NSObject, RliosServiceTestCallbackProtocol {
    private let result: @MainActor (Int, Set<String>) -> Void
    private let done: @MainActor () -> Void
    init(onResult: @escaping @MainActor (Int, Set<String>) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }
    func onResult(_ index: Int32, resultJSON: String?, err: String?) {
        let doc = (try? JSONSerialization.jsonObject(with: Data((resultJSON ?? "").utf8))) as? [String: Any]
        let open = (doc?["checks"] as? [[String: Any]] ?? [])
            .filter { ["ok", "available", "partial"].contains(($0["status"] as? String ?? "").lowercased()) }.compactMap { $0["id"] as? String }
        let values = (Int(index), Set(open))
        Task { @MainActor in result(values.0, values.1) }
    }
    func onDone() { Task { @MainActor in done() } }
}

/// rlios.SpeedTestCallback for several servers.
private final class CompoundSpeedCallback: NSObject, RliosSpeedTestCallbackProtocol {
    private let result: @MainActor (Int, String, String) -> Void
    private let done: @MainActor () -> Void
    init(onResult: @escaping @MainActor (Int, String, String) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }
    func onResult(_ index: Int32, download: String?, upload: String?, latencyMs: Int32, server: String?, err: String?) {
        let values = (Int(index), download ?? "", err ?? "")
        Task { @MainActor in result(values.0, values.1, values.2) }
    }
    func onDone() { Task { @MainActor in done() } }
}

/// The tests and searches opened from the home screen, one sheet for all of them.
enum HomeTool: Identifiable {
    case compound([StoredProfile])
    case warp(StoredProfile)
    case resolvers(StoredProfile)

    var id: String {
        switch self {
        case .compound: return "compound"
        case .warp(let profile): return "warp " + profile.id.uuidString
        case .resolvers(let profile): return "resolvers " + profile.id.uuidString
        }
    }
}

struct HomeToolSheet: ViewModifier {
    @EnvironmentObject private var store: ProfileStore
    @Binding var tool: HomeTool?

    func body(content: Content) -> some View {
        content.sheet(item: $tool) { tool in
            Group {
                switch tool {
                case .compound(let profiles): CompoundTestView(profiles: profiles)
                case .warp(let profile): WarpFinderView(profile: profile)
                case .resolvers(let profile): ResolverFinderView(profile: profile)
                }
            }
            .environmentObject(store).mobileThemed()
        }
    }
}

struct CompoundTestView: View {
    let profiles: [StoredProfile]
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    @StateObject private var model = CompoundTest()
    @AppStorage("compound-url") private var url = true
    @AppStorage("compound-remove") private var remove = false
    @AppStorage("compound-services") private var services = true
    @AppStorage("compound-speed") private var speed = false
    @AppStorage("compound-ids") private var ids = "telegram_web,youtube_web"

    private var chosen: [String] { ids.split(separator: ",").map(String.init) }

    var body: some View {
        NavigationStack {
            Form {
                Group {
                    Section {
                        Toggle("Тест задержки", isOn: $url)
                        if url { Toggle("Удалить недоступные", isOn: $remove) }
                    } header: { Text("Каждый шаг проверяет только профили, прошедшие предыдущий.") } footer: {
                        if url { Text("Удаляет профили, не прошедшие тест задержки.") }
                    }.mobileRow()
                    Section {
                        Toggle("Проверка сервисов", isOn: $services)
                        if services {
                            NavigationLink { picker } label: {
                                Text(verbatim: names.isEmpty ? String(localized: "Выберите сервисы") : names).lineLimit(2)
                            }
                        }
                    } footer: {
                        if services { Text("Профиль проходит, только если ему доступны все выбранные сервисы.") }
                    }.mobileRow()
                    Section {
                        Toggle("Тест скорости", isOn: $speed)
                    } footer: {
                        if speed { Text("Расходует трафик: десятки мегабайт на каждый сервер.") }
                    }.mobileRow()
                }
                .disabled(model.running)
                Section {
                    Button(model.running ? "Остановить" : "Начать") {
                        if model.running { model.stop() } else {
                            model.start(profiles, plan: CompoundTest.Plan(url: url, removeUnavailable: url && remove, services: services, speed: speed,
                                                                          ids: chosen), store: store)
                        }
                    }
                    .disabled(!model.running && (!(url || services || speed) || (services && chosen.isEmpty)))
                    if model.running {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text(verbatim: model.step).foregroundStyle(.secondary)
                        }
                    }
                    ForEach(Array(model.log.enumerated()), id: \.offset) { Text(verbatim: $0.element).font(.footnote).foregroundStyle(.secondary) }
                } footer: {
                    Text("Серверов в тесте: \(profiles.count)")
                }.mobileRow()
                if !model.rows.isEmpty {
                    Section("Прошли") {
                        ForEach(model.rows.filter { $0.services != false }) { row in
                            HStack(spacing: 8) {
                                Text(verbatim: row.name).lineLimit(1)
                                Spacer()
                                if row.services == true { Image(systemName: "checkmark").foregroundStyle(palette.accent) }
                                if !row.speed.isEmpty { Text(verbatim: row.speed).font(.geologica(13)).foregroundStyle(palette.muted) }
                                if let ms = row.latency { Text(verbatim: "\(ms) ms").font(.geologica(13)).foregroundStyle(ServerRow.color(ms)) }
                            }
                        }
                    }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle("Комплексный тест")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Готово") { dismiss() } } }
            .interactiveDismissDisabled(model.running)
        }
        // The service list is pushed inside: only the sheet's own end stops the test.
        .onDisappear { model.stop() }
    }

    private var names: String {
        CompoundTest.services.filter { chosen.contains($0.id) }.map(\.name).joined(separator: ", ")
    }

    private var picker: some View {
        Form {
            Section {
                ForEach(CompoundTest.services, id: \.id) { service in
                    Toggle(isOn: Binding(get: { chosen.contains(service.id) }, set: { on in
                        ids = (chosen.filter { $0 != service.id } + (on ? [service.id] : [])).joined(separator: ",")
                    })) { Text(verbatim: service.name) }
                }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Выберите сервисы")
        .navigationBarTitleDisplayMode(.inline)
    }
}
