import RawlineCore
import SwiftUI

/// The DPI bypass (RawlineMobile's DpiClient): strategies, their parts and checks come from the core, in this process.
enum DpiClient {
    struct Site: Hashable {
        let title: String
        let url: String
    }

    static let zapret = "zapret2", byedpi = "byedpi", telegram = "tgws"

    static let sites = [
        Site(title: "YouTube", url: "https://www.youtube.com/generate_204"),
        Site(title: "Discord", url: "https://discord.com/robots.txt"),
        Site(title: "Instagram", url: "https://www.instagram.com/robots.txt"),
        Site(title: "Facebook", url: "https://www.facebook.com/robots.txt"),
        Site(title: "X", url: "https://x.com/robots.txt"),
    ]
    /// Answered by the bypass itself, and only when Telegram's server answered it.
    static let telegramSite = Site(title: "Telegram", url: "http://check.telegram.invalid/")

    /// What the user typed as a site; nil when it is not one.
    static func site(_ text: String) -> Site? {
        let typed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let known = sites.first(where: { $0.title.caseInsensitiveCompare(typed) == .orderedSame }) { return known }
        guard let url = URL(string: typed.contains("://") ? typed : "https://" + typed), let host = url.host, host.contains("."),
              ["http", "https"].contains(url.scheme?.lowercased() ?? "") else { return nil }
        return Site(title: host.lowercased(), url: url.absoluteString)
    }

    /// A request to the core (RawlineCore's internal/dpi/api.go); what went wrong comes in "error".
    static func ask(_ op: String, _ fields: [String: Any] = [:]) async -> [String: Any] {
        var request = fields
        request["op"] = op
        request["lang"] = Bundle.main.preferredLocalizations.first ?? "ru"
        guard let data = try? JSONSerialization.data(withJSONObject: request) else { return [:] }
        let text = String(decoding: data, as: UTF8.self)
        let answer = await Task.detached { RliosDpi(text) }.value
        return ProfileFormFields.object(answer) ?? [:]
    }

    /// The ready strategies of an engine that this version can run.
    static func presets(_ catalog: [String: Any], _ engine: String) -> [[String: Any]] {
        list(catalog["presets"]).filter { text($0["engine"]) == engine && text($0["error"]).isEmpty }
    }

    static func list(_ value: Any?) -> [[String: Any]] { value as? [[String: Any]] ?? [] }
    static func text(_ value: Any?) -> String { value as? String ?? "" }

    /// "general (ALT11)" of "flowseal:general (ALT11)".
    static func presetTitle(_ preset: String) -> String { preset.firstIndex(of: ":").map { String(preset[preset.index(after: $0)...]) } ?? "" }

    static func kindTitle(_ engine: String) -> String {
        engine == telegram ? "Telegram WS" : engine == byedpi ? "ByeDPI" : "zapret2"
    }

    /// The outbound of a saved bypass.
    static func outbound(_ profile: StoredProfile) -> [String: Any] {
        ProfileFormFields.object(profile.json)?["outbound"] as? [String: Any] ?? [:]
    }

    static func strategyName(_ outbound: [String: Any]) -> String {
        if text(outbound["engine"]) == telegram { return "web.telegram.org" }
        let preset = text(outbound["preset"])
        return preset.isEmpty ? String(localized: "Своя стратегия") : presetTitle(preset)
    }

    static let builtInMode = String(localized: "Встроенный режим: iOS не даёт приложениям менять чужие пакеты. Приёмы применяются к соединениям самого Rawline, часть из них – приблизительно.")

    private static let sign = try? NSRegularExpression(
        pattern: #"--lua-desync=|--dpi-desync=|\b(?:winws2?|nfqws2?|ciadpi|byedpi)(?:\.exe)?\b[^\n]*\s-"#, options: .caseInsensitive)
    private static let options = try? NSRegularExpression(pattern: #"^(?:-{1,2}[A-Za-z][\w-]*(?:[= ]?[^\s-][^\s]*)?\s*)+$"#)

    /// A command line of ByeDPI, the options of zapret2 or a whole .bat, as people share them.
    static func looksLikeStrategy(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("{"), !trimmed.hasPrefix("[") else { return false }
        let all = NSRange(trimmed.startIndex..., in: trimmed)
        if sign?.firstMatch(in: trimmed, range: all) != nil { return true }
        return trimmed.hasPrefix("-") && !trimmed.contains("\n") && trimmed.count < 4096 && options?.firstMatch(in: trimmed, range: all) != nil
    }

    /// The profile of an outbound, as the parser returns one; throws what is wrong with it.
    static func profile(_ name: String, _ outbound: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: outbound)
        var error: NSError?
        let json = RliosProfileFromEditor(name, String(decoding: data, as: UTF8.self), &error)
        if let error { throw error }
        return json
    }

    /// The profile of a shared strategy; throws why there is none.
    static func profile(strategy: String) async throws -> String {
        let answer = await ask("parse", ["strategy": strategy])
        let problem = text(answer["error"])
        if !problem.isEmpty { throw NSError(domain: "Rawline", code: 1, userInfo: [NSLocalizedDescriptionKey: problem]) }
        let name = text(answer["name"])
        return try profile(name.isEmpty ? String(localized: "Обход DPI") : name,
                           ["type": "dpi", "engine": text(answer["engine"]), "strategy": text(answer["strategy"])])
    }

    private final class Result { var latency: Int? }

    /// Opens the site through a bypass that need not be saved: the milliseconds, or nil when it stays closed. Past a running
    /// tunnel, as every test of this app.
    @MainActor
    static func check(_ profile: String, _ site: Site, settings: VPNSettings) async -> Int? {
        let result = Result()
        var kept: URLTestCallback?
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            let callback = URLTestCallback(onResult: { _, ms in if ms >= 0 { result.latency = max(ms, 1) } }, onDone: { done.resume() })
            kept = callback
            var error: NSError?
            if !RliosBypassTest("[" + profile + "]", settings.json, site.url, 8000, callback, &error) { done.resume() }
        }
        _ = kept
        return result.latency
    }
}

/// What the screen does in the background: checks, the search for a strategy and the update of the sources.
@MainActor
final class DpiModel: ObservableObject {
    struct Form {
        var engine = DpiClient.zapret
        /// "auto", "all", "own" or the id of a ready strategy.
        var choice = "auto"
        var sites: Set<String> = ["YouTube", "Discord"]
        var ownSite = ""
        var name = ""
        var group = ""
    }
    struct Progress { var text: String; var done = 0; var all = 0 }
    /// The best strategy when none opened every site.
    struct Found: Identifiable { let id = UUID(); let name: String; let json: String; let closed: [String] }

    @Published private(set) var catalog: [String: Any] = [:]
    @Published private(set) var updating = false
    @Published private(set) var results: [UUID: String] = [:]
    @Published private(set) var checking: UUID?
    @Published private(set) var progress: Progress?
    @Published var found: Found?
    @Published var problem: String?
    private var run = 0

    func load() async {
        guard catalog.isEmpty else { return }
        let answer = await DpiClient.ask("catalog")
        if answer["tool"] != nil { catalog = answer } else { problem = DpiClient.text(answer["error"]) }
    }

    func update() {
        guard !updating else { return }
        updating = true
        Task {
            let answer = await DpiClient.ask("update")
            updating = false
            if answer["tool"] != nil { catalog = answer }
            let error = DpiClient.text(answer["error"])
            if !error.isEmpty { problem = String(localized: "Не получилось, остаются прежние: \(error)") }
        }
    }

    func check(_ profile: StoredProfile, settings: VPNSettings) {
        guard checking == nil else { return }
        checking = profile.id
        results[profile.id] = String(localized: "Проверяю…")
        let telegram = DpiClient.text(DpiClient.outbound(profile)["engine"]) == DpiClient.telegram
        Task {
            var open: [String] = [], closed: [String] = []
            for site in telegram ? [DpiClient.telegramSite] : DpiClient.sites {
                if let ms = await DpiClient.check(profile.json, site, settings: settings) {
                    open.append(site.title + " " + String(localized: "\(ms) мс"))
                } else { closed.append(site.title) }
            }
            var lines: [String] = []
            if !open.isEmpty { lines.append(String(localized: "открываются: \(open.joined(separator: ", "))")) }
            if !closed.isEmpty { lines.append(String(localized: "не открываются: \(closed.joined(separator: ", "))")) }
            results[profile.id] = lines.joined(separator: "\n")
            checking = nil
        }
    }

    func forget(_ id: UUID) { results.removeValue(forKey: id) }

    private func make(_ form: Form, _ preset: [String: Any]?) throws -> (name: String, json: String) {
        var outbound: [String: Any] = ["type": "dpi", "engine": form.engine]
        let id = DpiClient.text(preset?["id"])
        if form.engine == DpiClient.telegram { outbound["cloudflare"] = true } else {
            outbound["preset"] = id
            outbound["strategy"] = DpiClient.text(preset?["strategy"])
        }
        if form.engine == DpiClient.zapret, form.choice == "auto", let own = DpiClient.site(form.ownSite), own.title.contains(".") {
            outbound["hosts"] = [own.title]
        }
        let typed = form.name.trimmingCharacters(in: .whitespaces)
        let title = DpiClient.presetTitle(id)
        let name = !typed.isEmpty && form.choice != "all" ? typed : title.isEmpty ? "Telegram" : title
        return (name, try DpiClient.profile(name, outbound))
    }

    /// Makes what was chosen and hands it to `save`; the automatic choice first tries every ready strategy on the sites.
    func add(_ form: Form, settings: VPNSettings, save: @escaping ([String]) -> Void) {
        run += 1
        let mine = run
        problem = nil
        progress = Progress(text: String(localized: "Готовлю стратегии…"))
        Task {
            defer { if run == mine { progress = nil } }
            await load()
            guard run == mine else { return }
            let presets = DpiClient.presets(catalog, form.engine)
            do {
                if form.engine == DpiClient.telegram {
                    save([try make(form, nil).json])
                } else if presets.isEmpty {
                    problem = String(localized: "Список стратегий ещё не загрузился. Попробуйте ещё раз.")
                } else if form.choice == "auto" {
                    try await search(form, presets, settings: settings, mine: mine, save: save)
                } else if form.choice == "all" {
                    save(try presets.map { try make(form, $0).json })
                } else if let preset = presets.first(where: { DpiClient.text($0["id"]) == form.choice }) {
                    save([try make(form, preset).json])
                }
            } catch {
                if run == mine { problem = error.localizedDescription }
            }
        }
    }

    private final class Search {
        var left: [(name: String, json: String)] = []
        var done = 0
        var best: (name: String, json: String, closed: [String], time: Int)?
    }

    private func search(_ form: Form, _ presets: [[String: Any]], settings: VPNSettings, mine: Int, save: @escaping ([String]) -> Void) async throws {
        var sites = DpiClient.sites.filter { form.sites.contains($0.title) }
        if let own = DpiClient.site(form.ownSite), !sites.contains(own) { sites.append(own) }
        let search = Search()
        search.left = try presets.map { try make(form, $0) }
        let all = search.left.count
        progress = Progress(text: String(localized: "Подбираю стратегию: \(0) из \(all)"), done: 0, all: all)
        // Everything between the checks runs on the main actor, so nothing here needs a lock.
        @MainActor func work() async {
            // Nothing can be better than all of the sites.
            while run == mine, search.best?.closed.isEmpty != true, !search.left.isEmpty {
                let next = search.left.removeFirst()
                var closed: [String] = [], time = 0
                for site in sites {
                    guard run == mine else { return }
                    if let ms = await DpiClient.check(next.json, site, settings: settings) { time += ms } else { closed.append(site.title) }
                }
                guard run == mine else { return }
                let before = search.best?.closed.count ?? sites.count
                if closed.count < before || search.best.map({ closed.count == before && time < $0.time }) ?? false {
                    search.best = (next.name, next.json, closed, time)
                }
                search.done += 1
                progress = Progress(text: String(localized: "Подбираю стратегию: \(search.done) из \(all)"), done: search.done, all: all)
            }
        }
        async let first: Void = work()
        async let second: Void = work()
        async let third: Void = work()
        _ = await (first, second, third)
        guard run == mine else { return }
        guard let best = search.best else {
            problem = form.engine == DpiClient.zapret
                ? String(localized: "Ни одна стратегия не открыла эти сайты. Обновите стратегии, попробуйте ByeDPI или подключитесь к серверу.")
                : String(localized: "Ни одна стратегия не открыла эти сайты. Попробуйте zapret2 или подключитесь к серверу.")
            return
        }
        if best.closed.isEmpty { save([best.json]) } else { found = Found(name: best.name, json: best.json, closed: best.closed) }
    }

    func cancel() {
        guard progress != nil else { return }
        run += 1
        progress = nil
        // Only these checks: a ping or a speed test on another screen goes on.
        RliosStopBypassTest()
    }
}

/// «Обход DPI», laid out as in Rawline and RawlineMobile: the saved bypasses, then the strategies and how they run here.
struct DpiView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @StateObject private var model = DpiModel()
    @State private var adding = false
    @State private var actions: StoredProfile?
    @State private var editing: EditorTarget?
    @State private var removing: StoredProfile?
    @AppStorage("pinnedProfiles") private var pinnedRaw = ""
    private var pinned: Set<String> { Set(pinnedRaw.split(separator: ",").map(String.init)) }

    private var list: [StoredProfile] { store.db.profiles.filter { $0.type == "dpi" } }

    var body: some View {
        Form {
            Section {
                Button { adding = true } label: { Label("Добавить обход", systemImage: "plus") }
                if list.isEmpty {
                    Text("Rawline сам подберёт стратегию, которая работает в вашей сети.").font(.footnote).foregroundStyle(.secondary)
                }
                ForEach(list) { profile in
                    row(profile)
                        .onTapGesture { editing = EditorTarget(profile: profile) }
                        .onLongPressGesture(minimumDuration: 0.4) { actions = profile }
                        .swipeActions(edge: .leading, allowsFullSwipe: false) {
                            Button { model.check(profile, settings: store.settings) } label: { Label("Проверить", systemImage: "gauge.with.dots.needle.67percent") }.tint(.green)
                            if let link = profile.shareLink {
                                Button { UIPasteboard.general.string = link; store.message = String(localized: "Ссылка скопирована") } label: {
                                    Label("Поделиться", systemImage: "arrowshape.turn.up.right")
                                }.tint(.blue)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Удалить", role: .destructive) { removing = profile }
                            Button { pin(profile) } label: {
                                Label(pinned.contains(profile.id.uuidString) ? "Открепить" : "Закрепить", systemImage: "pin")
                            }.tint(.orange)
                        }
                }
            } header: { Text("Мои обходы") } footer: {
                Text("Открывает заблокированные сайты без сервера: адрес у вас остаётся свой. Это обычные профили: к ним можно подключиться, поставить первыми в цепочку перед сервером или выбрать в правиле маршрутизации для нужных сайтов.")
            }.mobileRow()
            Section {
                Button { model.update() } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(model.updating ? "Обновляю…" : "Обновить стратегии")
                            Text(verbatim: source).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        if model.updating { ProgressView() }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(model.updating)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Режим")
                    Text(verbatim: DpiClient.builtInMode).font(.caption).foregroundStyle(.secondary)
                }
            } header: { Text("Стратегии") }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Обход DPI")
        .navigationBarTitleDisplayMode(.inline)
        .task { await model.load() }
        .alert("Обход DPI", isPresented: Binding(get: { model.problem != nil && !adding }, set: { if !$0 { model.problem = nil } })) {
            Button("OK") {}
        } message: { Text(verbatim: model.problem ?? "") }
        .sheet(isPresented: $adding) {
            DpiAddView(model: model) { engine in
                // The editor opens once this sheet has gone.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { editing = EditorTarget(profile: nil, start: DpiClient.template(engine)) }
            }.environmentObject(store).mobileThemed()
        }
        .background {
            // Each window on a view of its own: several on one view would leave only the last.
            Color.clear.sheet(item: $actions) { menu($0).mobileThemed() }
            Color.clear.sheet(item: $editing) { target in
                ProfileEditorView(original: target.profile, start: target.start).environmentObject(store).mobileThemed()
            }
        }
        .alert("Удалить обход?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { profile in
            Button("Удалить", role: .destructive) { store.delete(at: IndexSet(integer: 0), in: [profile]) }
            Button("Отмена", role: .cancel) {}
        } message: { _ in Text("Удалить этот обход? Цепочки и правила, где он используется, перестанут работать.") }
    }

    private var source: String {
        let source = model.catalog["source"] as? [String: Any] ?? [:]
        let version = DpiClient.text(source["version"])
        guard !source.isEmpty else { return String(localized: "Загружает свежие стратегии и списки сайтов Flowseal.") }
        guard let updated = source["updated"] as? Double, updated > 0 else {
            return String(localized: "Готовые стратегии: Flowseal \(version), из комплекта Rawline.")
        }
        let date = Date(timeIntervalSince1970: updated).formatted(date: .abbreviated, time: .shortened)
        return String(localized: "Готовые стратегии: Flowseal \(version), обновлены \(date).")
    }

    private func row(_ profile: StoredProfile) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "shuffle").font(.system(size: 17)).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(verbatim: profile.name)
                    if pinned.contains(profile.id.uuidString) { Image(systemName: "pin.fill").font(.system(size: 11)).foregroundStyle(.secondary) }
                }
                Text(verbatim: details(profile)).font(.caption).foregroundStyle(.secondary)
                if let result = model.results[profile.id] { Text(verbatim: result).font(.caption).foregroundStyle(.secondary) }
                let services = store.serviceMarks(profile.id)
                if !services.isEmpty { ServiceStrip(marks: services).padding(.top, 2) }
            }
            Spacer(minLength: 8)
            if model.checking == profile.id || store.pinging.contains(profile.id) {
                ProgressView()
            } else if store.measuring.contains(profile.id) {
                SpeedGauge()
            } else if let info = store.exitInfo[profile.id], !info.isEmpty {
                Text(verbatim: info).font(.caption).foregroundStyle(info.hasPrefix("✕") ? .red : .green).lineLimit(1)
            } else if let ms = store.latency[profile.id] {
                if ms > 0 { Text("\(ms) ms").font(.caption).foregroundStyle(ServerRow.color(ms)) }
                else { Text("недоступен").font(.caption).foregroundStyle(.secondary) }
            }
            Image(systemName: "chevron.right").font(.system(size: 13, weight: .semibold)).foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
    }

    private func details(_ profile: StoredProfile) -> String {
        let outbound = DpiClient.outbound(profile)
        let engine = DpiClient.text(outbound["engine"])
        let place = store.db.subscriptions.first { $0.id.uuidString == profile.group }?.name ?? String(localized: "Список серверов")
        let strategy = engine == DpiClient.telegram ? "" : DpiClient.strategyName(outbound)
        return [DpiClient.kindTitle(engine), strategy == profile.name ? "" : strategy, place].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private func pin(_ profile: StoredProfile) {
        var set = pinned
        if set.contains(profile.id.uuidString) { set.remove(profile.id.uuidString) } else { set.insert(profile.id.uuidString) }
        pinnedRaw = set.sorted().joined(separator: ",")
    }

    private func menu(_ profile: StoredProfile) -> some View {
        let isPinned = pinned.contains(profile.id.uuidString)
        let running = vpn.isActive && store.selected?.id == profile.id
        return FittedSheet {
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: profile.name)
                        .font(.geologica(18, .bold)).lineLimit(2)
                        .padding(.horizontal, 6).padding(.top, 22).padding(.bottom, 4)
                    Button { actions = nil; pin(profile) } label: { Label(isPinned ? "Открепить" : "Закрепить", systemImage: isPinned ? "pin.slash" : "pin") }
                    Button {
                        actions = nil
                        if running { vpn.disconnect() } else {
                            store.select(profile)
                            if vpn.isActive { vpn.reload(store) } else { Task { await vpn.connect(profile: profile, settings: store.settings) } }
                        }
                    } label: { Label(running ? "Остановить" : "Запустить", systemImage: running ? "stop.fill" : "play.fill") }
                    Button { actions = nil; model.check(profile, settings: store.settings) } label: { Label("Проверить сайты", systemImage: "checkmark.circle") }
                    if let link = profile.shareLink {
                        Button {
                            UIPasteboard.general.string = link
                            store.message = String(localized: "Ссылка скопирована")
                            actions = nil
                        } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
                    }
                    let strategy = DpiClient.text(DpiClient.outbound(profile)["strategy"])
                    if !strategy.isEmpty {
                        Button {
                            UIPasteboard.general.string = strategy
                            store.message = String(localized: "Стратегия скопирована")
                            actions = nil
                        } label: { Label("Копировать стратегию", systemImage: "text.alignleft") }
                    }
                    Button { actions = nil; editing = EditorTarget(profile: profile) } label: { Label("Изменить", systemImage: "pencil") }
                    Button { store.duplicate([profile]); actions = nil } label: { Label("Дублировать", systemImage: "plus.square.on.square") }
                    Button(role: .destructive) { actions = nil; removing = profile } label: { Label("Удалить", systemImage: "trash") }
                    Divider()
                    Button { actions = nil; store.test([profile]) } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.67percent") }
                    Button { actions = nil; store.speedTest([profile]) } label: { Label("Тест скорости", systemImage: "speedometer") }
                    Button { actions = nil; store.serviceTest([profile]) } label: { Label("Проверка сервисов", systemImage: "checkmark.shield") }
                    Button { store.clearLatency(for: [profile.id]); model.forget(profile.id); actions = nil } label: { Label("Очистить результат теста", systemImage: "eraser") }
                }
                .buttonStyle(SheetRowStyle())
                .padding(.horizontal, 14).padding(.bottom, 16)
            }
            .frame(maxHeight: UIScreen.main.bounds.height * 0.72)
        }
    }
}

extension DpiClient {
    /// What the editor of a new bypass starts from.
    static func template(_ engine: String) -> String {
        engine == telegram ? #"{"type":"dpi","engine":"tgws","cloudflare":true}"#
            : engine == byedpi ? #"{"type":"dpi","engine":"byedpi"}"# : #"{"type":"dpi","engine":"zapret2","driver":true}"#
    }
}

/// «Добавить обход DPI»: the way, the strategy and the sites it has to open.
struct DpiAddView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: DpiModel
    let openEditor: (String) -> Void
    @State private var form = DpiModel.Form()

    private static let kinds: [(id: String, title: LocalizedStringKey, about: LocalizedStringKey)] = [
        (DpiClient.zapret, "zapret2", "Самый сильный: сайты, видео, голос Discord и игры."),
        (DpiClient.byedpi, "ByeDPI", "Простой: только сайты."),
        (DpiClient.telegram, "Telegram через WebSocket", "Только для Telegram: сообщения, фото и видео, но не звонки."),
    ]

    private var automatic: Bool { form.engine != DpiClient.telegram && form.choice == "auto" }
    private var own: Bool { form.engine != DpiClient.telegram && form.choice == "own" }

    var body: some View {
        NavigationStack {
            Form {
                Group {
                    Section {
                        ForEach(Self.kinds, id: \.id) { item in
                            Button { form.engine = item.id; form.choice = "auto" } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title)
                                        Text(item.about).font(.footnote).foregroundStyle(.secondary)
                                    }
                                    Spacer(minLength: 8)
                                    ChoiceMark(form.engine == item.id)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(form.engine == item.id ? .isSelected : [])
                        }
                    } header: { Text("Способ") }.mobileRow()
                    if form.engine != DpiClient.telegram {
                        Section {
                            ChoiceRow("Стратегия", selection: $form.choice, options:
                                [(Text("Подобрать автоматически (рекомендуется)"), "auto")]
                                + DpiClient.presets(model.catalog, form.engine).map { (Text(verbatim: DpiClient.text($0["name"])), DpiClient.text($0["id"])) }
                                + [(Text("Все готовые стратегии сразу"), "all"), (Text("Собрать свою или вставить текст"), "own")])
                        }.mobileRow()
                    }
                    if automatic {
                        Section {
                            ForEach(DpiClient.sites, id: \.self) { site in
                                Toggle(isOn: Binding(get: { form.sites.contains(site.title) }, set: { on in
                                    if on { form.sites.insert(site.title) } else { form.sites.remove(site.title) }
                                })) { Text(verbatim: site.title) }
                            }
                            TextField("Ещё сайт, например example.com", text: $form.ownSite)
                                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        } header: { Text("Должны открываться") } footer: {
                            Text("Rawline по очереди попробует готовые стратегии и возьмёт ту, что открывает эти сайты быстрее всех.")
                        }.mobileRow()
                    }
                    if !own {
                        Section {
                            if form.engine == DpiClient.telegram || form.choice != "all" {
                                LabeledContent("Название") { TextField(placeholder, text: $form.name).multilineTextAlignment(.trailing) }
                            }
                            ChoiceRow("Группа", selection: $form.group,
                                      options: [(Text("Список серверов"), "")] + store.db.subscriptions.map { (Text(verbatim: $0.name), $0.id.uuidString) })
                        }.mobileRow()
                    }
                }
                .disabled(model.progress != nil)
                Section {
                    Button(action: start) {
                        HStack {
                            Text(own ? "Открыть редактор" : automatic ? "Подобрать и добавить" : "Добавить")
                            Spacer()
                            if let progress = model.progress, progress.all == 0 { ProgressView() }
                        }
                    }
                    .disabled(model.progress != nil)
                    if let progress = model.progress {
                        Text(verbatim: progress.text).font(.footnote).foregroundStyle(.secondary)
                        if progress.all > 0 { ProgressView(value: Double(progress.done), total: Double(progress.all)) }
                        Button("Остановить") { model.cancel() }
                    }
                    if let problem = model.problem { Text(verbatim: problem).font(.footnote).foregroundStyle(.red) }
                }.mobileRow()
            }
            .mobileForm()
            .navigationTitle("Добавить обход DPI")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } } }
            .alert("Добавить обход DPI", isPresented: Binding(get: { model.found != nil }, set: { if !$0 { model.found = nil } }), presenting: model.found) { found in
                Button("Добавить") { save([found.json]) }
                Button("Отмена", role: .cancel) {}
            } message: { found in
                Text("Лучше всех «\(found.name)», но не открываются: \(found.closed.joined(separator: ", ")). Добавить её?")
            }
        }
        .task {
            model.problem = nil
            await model.load()
        }
        .interactiveDismissDisabled(model.progress != nil)
        .onDisappear {
            model.cancel()
            model.problem = nil
        }
    }

    private var placeholder: String {
        form.engine == DpiClient.telegram ? "Telegram" : automatic ? String(localized: "Как у стратегии") : DpiClient.presetTitle(form.choice)
    }

    private func start() {
        if own {
            let engine = form.engine
            dismiss()
            openEditor(engine)
            return
        }
        if automatic {
            let typed = form.ownSite.trimmingCharacters(in: .whitespaces)
            if !typed.isEmpty, DpiClient.site(typed) == nil { model.problem = String(localized: "Это не сайт."); return }
            if typed.isEmpty, form.sites.isEmpty { model.problem = String(localized: "Отметьте хотя бы один сайт."); return }
        }
        model.add(form, settings: store.settings, save: save)
    }

    private func save(_ profiles: [String]) {
        do {
            try store.keepBypasses(profiles, group: form.group)
            dismiss()
        } catch { model.problem = error.localizedDescription }
    }
}
