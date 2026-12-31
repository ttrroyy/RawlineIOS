import RawlineCore
import SwiftUI

/// The searches of rlios finder_core.go, run in the app process: WARP addresses that work on this network, and resolvers
/// a DNS tunnel gets through.
@MainActor
final class FinderModel: ObservableObject {
    struct Found: Identifiable, Hashable {
        let address: String
        let latency: Int
        /// WARP over WireGuard that passes only with AmneziaWG's junk packets in front.
        let junk: Bool
        var id: String { address }
    }

    @Published private(set) var found: [Found] = []
    @Published private(set) var running = false
    @Published private(set) var done = 0
    @Published private(set) var total = 0
    @Published private(set) var note: String?
    private var callback: FinderCallback?
    private var run = 0

    /// `begin` starts the search with the callback and returns its error, if any.
    func start(_ begin: @escaping (FinderCallback) -> NSError?) {
        stop()
        run += 1
        let mine = run
        found = []
        done = 0
        total = 0
        note = nil
        running = true
        let callback = FinderCallback(
            onResult: { [weak self] item in
                guard let self, self.run == mine, !self.found.contains(where: { $0.address == item.address }) else { return }
                self.found.append(item)
                self.found.sort { $0.latency < $1.latency }
            },
            onProgress: { [weak self] done, total in
                guard let self, self.run == mine else { return }
                (self.done, self.total) = (done, total)
            },
            onDone: { [weak self] error in self?.finished(mine, error) })
        self.callback = callback
        Task.detached { [weak self] in
            guard let error = begin(callback) else { return }
            await self?.finished(mine, error.localizedDescription)
        }
    }

    private func finished(_ mine: Int, _ error: String) {
        guard run == mine else { return }
        running = false
        callback = nil
        note = error.isEmpty ? nil : error
    }

    func stop() {
        guard running else { return }
        RliosStopFinder()
    }
}

/// rlios.FinderCallback; Go calls it from its own threads.
final class FinderCallback: NSObject, RliosFinderCallbackProtocol {
    private let result: @MainActor (FinderModel.Found) -> Void
    private let progress: @MainActor (Int, Int) -> Void
    private let done: @MainActor (String) -> Void

    init(onResult: @escaping @MainActor (FinderModel.Found) -> Void, onProgress: @escaping @MainActor (Int, Int) -> Void,
         onDone: @escaping @MainActor (String) -> Void) {
        result = onResult
        progress = onProgress
        done = onDone
    }

    func onResult(_ address: String?, latencyMs: Int32, junk: Bool) {
        let item = FinderModel.Found(address: address ?? "", latency: Int(latencyMs), junk: junk)
        Task { @MainActor in result(item) }
    }

    func onProgress(_ done: Int32, total: Int32) {
        let values = (Int(done), Int(total))
        Task { @MainActor in progress(values.0, values.1) }
    }

    func onDone(_ err: String?) {
        let text = err ?? ""
        Task { @MainActor in done(text) }
    }
}

/// «Найти адрес WARP» (RawlineMobile's WarpFinderActivity): addresses the profile connects through on this network; a
/// tap puts one into the profile.
struct WarpFinderView: View {
    let profile: StoredProfile
    /// For a WARP that is not saved yet: takes the profile with the address written in.
    var chosen: ((String) -> Void)?
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = FinderModel()
    @State private var ipv6 = false
    @State private var extendedPorts = false
    @AppStorage("warp-finder-preset") private var preset = "balanced"
    @State private var error: String?

    private static let presets: [(id: String, label: String)] = [
        ("turbo", "Turbo"),
        ("fast", "Fast"),
        ("balanced", "Balanced"),
        ("thorough", "Thorough"),
        ("ironclad", "Ironclad"),
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Искать адреса IPv6", isOn: $ipv6).disabled(model.running)
                    Toggle("Расширенные порты", isOn: $extendedPorts).disabled(model.running)
                    ChoiceRow("Профиль сканирования", selection: $preset, options: Self.presets.map { (Text(verbatim: $0.label), $0.id) })
                        .disabled(model.running)
                    Button(model.running ? "Остановить" : model.found.isEmpty ? "Начать поиск" : "Искать снова") {
                        if model.running { model.stop() } else { search() }
                    }
                    if model.running {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text(model.total > 0 ? "\(model.done) с из \(model.total) с" : "Подготовка…").foregroundStyle(.secondary)
                        }
                    }
                    if let text = error ?? model.note { Text(verbatim: text).font(.footnote).foregroundStyle(.secondary) }
                } footer: {
                    Text("Проверяет адреса Cloudflare в вашей сети напрямую, мимо VPN. Рабочим считается адрес, через который действительно открылась страница.")
                }.mobileRow()
                if !model.found.isEmpty {
                    Section {
                        ForEach(model.found) { item in
                            Button { use(item) } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(verbatim: item.address)
                                        if item.junk { Text("С пакетами AmneziaWG").font(.caption).foregroundStyle(.secondary) }
                                    }
                                    Spacer()
                                    Text(verbatim: "\(item.latency) ms").foregroundStyle(ServerRow.color(item.latency))
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    } header: { Text("Рабочие адреса") } footer: {
                        Text("Нажмите на адрес, чтобы записать его в профиль.")
                    }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle("Найти адрес WARP")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Готово") { dismiss() } } }
            .onDisappear { model.stop() }
        }
    }

    private func search() {
        // Its key can hold one session: the search would take the tunnel's over.
        guard !ProfileStore.heldByTunnel(profile) else {
            error = String(localized: "Сессия этого WARP занята туннелем: отключите VPN для поиска")
            return
        }
        error = nil
        let (json, settings, url, six, ext, chosenPreset) = (profile.json, store.settings.json, store.settings.testURL, ipv6, extendedPorts, preset)
        model.start { callback in
            var error: NSError?
            RliosSetFinderPreset(chosenPreset)
            return RliosFindWarp(json, settings, url, six, ext, callback, &error) ? nil : error ?? NSError(domain: "Rawline", code: 4)
        }
    }

    private func use(_ item: FinderModel.Found) {
        model.stop()
        // As it is now: it may have been edited since the screen opened.
        let current = store.db.profiles.first { $0.id == profile.id } ?? profile
        var failure: NSError?
        let json = RliosWarpWithAddress(current.json, item.address, item.junk, &failure)
        if let failure {
            error = failure.localizedDescription
            return
        }
        if let chosen {
            dismiss()
            return chosen(json)
        }
        do {
            try store.saveEdited(profileJSON: json, replacing: current)
            store.message = String(localized: "Адрес WARP записан: \(item.address)")
            dismiss()
        } catch { self.error = error.localizedDescription }
    }
}

/// The search for resolvers of a DNS tunnel (RawlineMobile's ResolverScanActivity): a built-in list or one's own; the
/// ones the tunnel's server answered through go into the profile.
struct ResolverFinderView: View {
    let profile: StoredProfile
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = FinderModel()
    @AppStorage("resolver-finder-list") private var listID = ResolverLists.russia.rawValue
    @AppStorage("resolver-finder-own") private var own = ""
    @State private var off: Set<String> = []
    @State private var error: String?

    private var list: ResolverLists { ResolverLists(rawValue: listID) ?? .russia }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ChoiceRow("Список", selection: $listID, options: ResolverLists.allCases.map { (Text(verbatim: $0.title), $0.rawValue) })
                        .disabled(model.running)
                    if list == .own {
                        TextField("8.8.8.8\n1.1.1.0/24\n9.9.9.9:5353", text: $own, axis: .vertical).lineLimit(3...10)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().disabled(model.running)
                    }
                    Button(model.running ? "Остановить" : model.found.isEmpty ? "Начать поиск" : "Искать снова") {
                        if model.running { model.stop() } else { search() }
                    }
                    if model.running {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text(model.total > 0 ? "Проверено \(model.done) из \(model.total)" : "Подготовка…").foregroundStyle(.secondary)
                        }
                    }
                    if let text = error ?? model.note { Text(verbatim: text).font(.footnote).foregroundStyle(.secondary) }
                } footer: {
                    Text("Ищет DNS-серверы, через которые отвечает сервер этого туннеля. Поиск идёт мимо VPN и заканчивается, когда найдено 20.")
                }.mobileRow()
                if !model.found.isEmpty {
                    Section {
                        ForEach(model.found) { item in
                            Button { if !off.insert(item.address).inserted { off.remove(item.address) } } label: {
                                HStack {
                                    ChoiceMark(!off.contains(item.address), many: true)
                                    Text(verbatim: item.address)
                                    Spacer()
                                    Text(verbatim: "\(item.latency) ms").foregroundStyle(ServerRow.color(item.latency))
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                        Button("Записать выбранные в профиль") { use() }
                            .disabled(model.found.allSatisfy { off.contains($0.address) })
                    } header: { Text("Рабочие резолверы") } footer: {
                        Text("Заменят резолверы, которые записаны в профиле сейчас.")
                    }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle("Найти резолверы")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Готово") { dismiss() } } }
            .onDisappear { model.stop() }
        }
    }

    private func search() {
        error = nil
        off = []
        let (json, chosen, typed) = (profile.json, list, own)
        model.start { callback in
            var error: NSError?
            let text = chosen == .own ? typed : chosen.text
            return RliosFindResolvers(json, text, callback, &error) ? nil : error ?? NSError(domain: "Rawline", code: 4)
        }
    }

    private func use() {
        model.stop()
        let current = store.db.profiles.first { $0.id == profile.id } ?? profile
        let lines = model.found.map(\.address).filter { !off.contains($0) }
        var failure: NSError?
        let json = RliosProfileWithResolvers(current.json, lines.joined(separator: "\n"), &failure)
        if let failure {
            error = failure.localizedDescription
            return
        }
        do {
            try store.saveEdited(profileJSON: json, replacing: current)
            store.message = String(localized: "Записано резолверов: \(lines.count)")
            dismiss()
        } catch { self.error = error.localizedDescription }
    }
}
