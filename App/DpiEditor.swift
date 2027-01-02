import RawlineCore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// RawlineMobile's DpiSettingsActivity: a ready strategy or the user's own, taken apart into what it is for and the tricks
/// used, each with a switch and a form of its parameters. The core describes and changes the strategy.
struct DpiFormFields: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    /// The outbound's JSON. It changes only with a choice of the user's, or opening a profile would count as an edit.
    @Binding var text: String
    let fresh: Bool

    @State private var catalog: [String: Any] = [:]
    @State private var guide: [String: Any] = [:]
    @State private var guideEngine = ""
    @State private var blocks: [[String: Any]] = []
    @State private var problem = ""
    @State private var warnings: [String] = []
    @State private var rough: [String] = []
    /// The strategy behind the rows.
    @State private var shown = ""
    @State private var request = 0
    @State private var started = false
    @State private var sheet: Sheet?
    @State private var refused: String?
    @State private var checking = false
    @State private var checkText = ""
    @State private var askingSite = false
    @State private var typedSite = ""

    private static let trick = "--lua-desync="

    private enum Sheet: Identifiable {
        case parts
        case tricks(block: [String: Any], experienced: Bool)
        case trick([String: Any])
        case part([String: Any])
        case text
        var id: String {
            switch self {
            case .parts: return "parts"
            case .tricks(let block, let experienced): return "tricks" + DpiClient.text(block["id"]) + String(experienced)
            case .trick(let item): return "trick" + DpiClient.text(item["id"])
            case .part(let item): return "part" + DpiClient.text(item["id"])
            case .text: return "text"
            }
        }
    }

    private var outbound: [String: Any] { ProfileFormFields.object(text) ?? [:] }
    private func value(_ key: String) -> String { DpiClient.text(outbound[key]) }
    private var engine: String { value("engine") }
    private var zapret: Bool { engine == DpiClient.zapret }
    private var telegram: Bool { engine == DpiClient.telegram }
    private var disabled: [String] { Self.names(outbound["disabled"]) }

    private static func names(_ value: Any?) -> [String] { value as? [String] ?? (value as? String).map { [$0] } ?? [] }

    /// An empty value is not written at all.
    private func set(_ fields: [String: Any]) {
        var next = outbound
        for (key, value) in fields {
            let empty = (value as? String)?.isEmpty ?? (value as? [String])?.isEmpty ?? (value as? Bool).map { !$0 } ?? false
            if empty { next.removeValue(forKey: key) } else { next[key] = value }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: next) else { return }
        text = ProfileFormFields.pretty(String(decoding: data, as: UTF8.self))
    }

    private func string(_ key: String, lowercased: Bool = false) -> Binding<String> {
        Binding(get: { value(key) }, set: {
            let typed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            set([key: lowercased ? typed.lowercased() : typed])
        })
    }

    private func flag(_ key: String) -> Binding<Bool> { Binding(get: { outbound[key] as? Bool ?? false }, set: { set([key: $0]) }) }

    private func sites(_ key: String) -> Binding<String> {
        Binding(get: { Self.names(outbound[key]).joined(separator: "\n") }, set: {
            set([key: $0.lowercased().components(separatedBy: CharacterSet(charactersIn: ",; \n\r\t")).filter { !$0.isEmpty }])
        })
    }

    var body: some View {
        Group {
            Section {
                PrefChoiceRow(title: String(localized: "Способ"), options: [
                    ("zapret2", DpiClient.zapret), ("ByeDPI", DpiClient.byedpi), (String(localized: "Telegram через WebSocket"), DpiClient.telegram),
                ], selection: Binding(get: { engine }, set: { if $0 != engine { choose(engine: $0) } }))
                Text(about).font(.footnote).foregroundStyle(.secondary)
                if !telegram {
                    PrefChoiceRow(title: String(localized: "Стратегия"), options: strategies, selection: Binding(get: { value("preset") }, set: choose(preset:)))
                }
            }.mobileRow()
            if telegram {
                Section {
                    Toggle("Если Telegram не отвечает, идти через Cloudflare", isOn: flag("cloudflare"))
                    PrefTextRow(title: String(localized: "Свои домены Cloudflare"), value: sites("cloudflare_domains"), multiline: true,
                                placeholder: String(localized: "Пусто – готовый список"))
                } header: { Text(verbatim: "Telegram") }.mobileRow()
            } else {
                parts
                Section {
                    if zapret {
                        PrefChoiceRow(title: String(localized: "Работает"), options: [
                            (String(localized: "Только из списков стратегии"), ""), (String(localized: "И для известных заблокированных адресов"), "loaded"),
                            (String(localized: "Для всех сайтов"), "any"),
                        ], selection: Binding(get: { value("ipset") == "none" ? "" : value("ipset") }, set: { set(["ipset": $0]) }))
                        PrefTextRow(title: String(localized: "Добавить сайты"), value: sites("hosts"), multiline: true,
                                    placeholder: String(localized: "например, example.com"))
                        PrefTextRow(title: String(localized: "Не трогать сайты"), value: sites("exclude_hosts"), multiline: true,
                                    placeholder: String(localized: "Добавьте сайт, если он перестал открываться"))
                        Toggle("Применять и к играм (порты 1024–65535)", isOn: flag("game_filter"))
                        PrefChoiceRow(title: String(localized: "Видео YouTube"), options: [
                            (String(localized: "Обычный"), ""), (String(localized: "Через WebSocket: ложный пакет"), "ws-fake"),
                            (String(localized: "Через WebSocket: другой порядок"), "ws-disorder"), (String(localized: "Через WebSocket: другой порядок, 2"), "ws-disorder2"),
                        ], selection: string("youtube"))
                    }
                    PrefTextRow(title: String(localized: "Имя в ложных пакетах"), value: string("fake_sni", lowercased: true), placeholder: "www.google.com")
                } header: { Text(zapret ? "Для каких сайтов и игр" : "Дополнительно") } footer: {
                    Text("Имя в ложных пакетах увидит фильтр вместо настоящего. Должно быть именем сайта, который у вас открывается.")
                }.mobileRow()
            }
            check
        }
        .task {
            guard !started else { return }
            started = true
            await start()
        }
        .sheet(item: $sheet) { window($0).mobileThemed() }
        .alert("Стратегия", isPresented: Binding(get: { refused != nil }, set: { if !$0 { refused = nil } })) { Button("OK") {} } message: { Text(verbatim: refused ?? "") }
    }

    private var about: LocalizedStringKey {
        if telegram { return "Только для Telegram: его соединения уходят как обычный сайт. Звонки идут напрямую." }
        return zapret ? "Самый сильный способ: сайты, видео, голос и игры. На iPhone работает встроенный режим: приёмы применяются к соединениям самого Rawline, часть из них – приблизительно."
            : "Простой способ: меняет только соединения самого Rawline."
    }

    private var strategies: [(String, String)] {
        let now = value("preset")
        let ready = DpiClient.presets(catalog, engine).map { (DpiClient.text($0["name"]), DpiClient.text($0["id"])) }
        // A preset of another version of the sources works by its saved text.
        let lost = !now.isEmpty && !ready.contains { $0.1 == now } ? [(DpiClient.presetTitle(now), now)] : []
        return [(String(localized: "Своя стратегия"), "")] + ready + lost
    }

    // MARK: the parts

    private struct Line: Identifiable {
        let id: String
        let block: [String: Any]
        let trick: [String: Any]?
        var item: [String: Any] { trick ?? block }
    }

    private var lines: [Line] {
        blocks.flatMap { block -> [Line] in
            [Line(id: "part:" + DpiClient.text(block["id"]), block: block, trick: nil)]
                + DpiClient.list(block["items"]).map { Line(id: "trick:" + DpiClient.text($0["id"]), block: block, trick: $0) }
        }
    }

    private var parts: some View {
        Section {
            if !problem.isEmpty { Text(verbatim: problem).font(.footnote).foregroundStyle(.red) }
            if blocks.isEmpty && problem.isEmpty && started && value("preset").isEmpty {
                Text("Стратегия пока пустая. Нажмите «Добавить часть» и выберите, что нужно открыть: сайты, YouTube, голос Discord или игры. Каждая часть сразу готова к работе.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if !warnings.isEmpty {
                Text("Во встроенном режиме не сработает: \(warnings.joined(separator: "; "))").font(.footnote).foregroundStyle(.secondary)
            }
            if !rough.isEmpty {
                Text("Во встроенном режиме сработает приблизительно, без параметров в скобках: \(rough.joined(separator: "; "))").font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(lines) { line in row(line) }
            Button { sheet = .parts } label: { Label("Добавить часть", systemImage: "plus") }.disabled(guide.isEmpty)
            Button { sheet = .text } label: {
                PrefLabel(title: String(localized: "Текст стратегии"), summary: String(localized: "Вставить, скопировать или написать с подсказками"))
            }.buttonStyle(.plain)
        } header: { Text("Части стратегии") } footer: {
            Text("Часть отвечает за один вид соединений: сайты, YouTube, голос Discord, игры.")
        }.mobileRow()
    }

    private func row(_ line: Line) -> some View {
        let id = DpiClient.text(line.item["id"])
        let off = disabled.contains(id) || line.trick != nil && disabled.contains(DpiClient.text(line.block["id"]))
        let detail = DpiClient.text(line.item["detail"])
        return HStack(spacing: 10) {
            Menu {
                if let trick = line.trick {
                    Button { sheet = .trick(trick) } label: { Label("Настроить", systemImage: "slider.horizontal.3") }
                } else {
                    if zapret { Button { sheet = .part(line.block) } label: { Label("Для каких соединений", systemImage: "slider.horizontal.3") } }
                    Button { sheet = .tricks(block: line.block, experienced: false) } label: { Label("Добавить приём", systemImage: "plus") }
                }
                Button(role: .destructive) { change(["action": "remove", "id": id]) } label: { Label("Удалить", systemImage: "trash") }
            } label: {
                HStack(spacing: 10) {
                    if line.trick == nil { Image(systemName: "square.3.layers.3d").foregroundStyle(palette.accent) }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: DpiClient.text(line.item["title"])).font(line.trick == nil ? .geologica(16, .bold) : .geologica(15)).foregroundStyle(palette.text)
                        if !detail.isEmpty { Text(verbatim: detail).font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(3) }
                    }
                    .multilineTextAlignment(.leading)
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(guide.isEmpty)
            Toggle(isOn: Binding(get: { !disabled.contains(id) }, set: { on in
                set(["disabled": on ? disabled.filter { $0 != id } : disabled + [id]])
            })) { Text(verbatim: DpiClient.text(line.item["title"])) }
                .labelsHidden()
        }
        .padding(.leading, line.trick == nil ? 0 : 22)
        .opacity(off ? 0.55 : 1)
    }

    @ViewBuilder private func window(_ sheet: Sheet) -> some View {
        switch sheet {
        case .parts:
            DpiChoiceSheet(title: String(localized: "Добавить часть"), items: DpiClient.list(guide["parts"])) { change(["action": "add", "text": DpiClient.text($0["id"])]) }
        case .tricks(let block, let experienced):
            let fields = block["fields"] as? [String: Any] ?? [:]
            let udp = fields["filter-udp"] != nil, tcp = fields["filter-tcp"] != nil
            // Only what can work on the traffic of this part.
            let fitting = DpiClient.list(guide["tricks"]).filter { item in
                !(udp && !tcp && item["udp"] as? Bool != true || tcp && !udp && item["tcp"] as? Bool != true)
            }
            let rare = fitting.contains { $0["more"] as? Bool == true }
            DpiChoiceSheet(title: String(localized: "Добавить приём"), items: fitting.filter { ($0["more"] as? Bool ?? false) == experienced },
                           more: rare && !experienced ? { next(.tricks(block: block, experienced: true)) } : nil) { item in
                let quic = DpiClient.text(item["example_udp"])
                let example = udp && !tcp && !quic.isEmpty ? quic : DpiClient.text(item["example"])
                change(["action": "add", "id": DpiClient.text(block["id"]), "text": zapret ? Self.trick + example : example])
            }
        case .trick(let item): trickForm(item)
        case .part(let block):
            let parameters = DpiClient.list(guide["fields"])
            let now = (block["fields"] as? [String: Any] ?? [:]).compactMapValues { $0 as? String }
            DpiParameterSheet(title: String(localized: "Часть стратегии"),
                              about: String(localized: "Здесь выбирается, к каким соединениям относятся приёмы этой части. Пустое поле – без ограничения."),
                              parameters: parameters, values: now) { filled in
                var fields: [String: String] = [:]
                for parameter in parameters { fields[DpiClient.text(parameter["id"])] = "" }
                for (id, value) in filled { fields[id] = value }
                change(["action": "part", "id": DpiClient.text(block["id"]), "fields": fields])
            }
        case .text:
            DpiTextSheet(engine: engine, start: shown.isEmpty ? value("strategy") : shown) { typed in
                set(["preset": "", "strategy": typed])
                shown = typed
                describe()
            } other: { read in
                take(read)
            }
        }
    }

    /// The next sheet, once the one on the screen has gone.
    private func next(_ value: Sheet) { DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { sheet = value } }

    private func trickForm(_ item: [String: Any]) -> some View {
        let text = DpiClient.text(item["detail"])
        let pieces = text.components(separatedBy: ":")
        let name = zapret ? pieces[0] : String(text.prefix(2))
        let described = DpiClient.list(guide["tricks"]).first { DpiClient.text($0["id"]) == name } ?? [:]
        let parameters = DpiClient.list(described["params"])
        let known = Set(parameters.map { DpiClient.text($0["id"]) })
        var values: [String: String] = [:], unknown: [String] = []
        if zapret {
            for piece in pieces.dropFirst() {
                let pair = piece.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                values[pair[0]] = pair.count > 1 ? pair[1] : ""
                if !known.contains(pair[0]) { unknown.append(piece) }
            }
        } else {
            values["value"] = text.dropFirst(2).trimmingCharacters(in: CharacterSet(charactersIn: " \""))
        }
        let title = DpiClient.text(described["title"])
        return DpiParameterSheet(title: title.isEmpty ? name : title, about: DpiClient.text(described["about"]), parameters: parameters, values: values) { filled in
            let next: String
            if zapret {
                next = Self.trick + ([name] + filled.map { $0.1.isEmpty ? $0.0 : $0.0 + "=" + $0.1 } + unknown).joined(separator: ":")
            } else {
                let value = filled.first?.1 ?? ""
                next = value.contains(" ") ? "\(name) \"\(value)\"" : name + value
            }
            change(["action": "replace", "id": DpiClient.text(item["id"]), "text": next])
        }
    }

    // MARK: the strategy

    private func start() async {
        catalog = await DpiClient.ask("catalog")
        problem = DpiClient.text(catalog["error"])
        // A beginner starts from something that works.
        if fresh, !telegram, value("preset").isEmpty, value("strategy").isEmpty { firstPreset() }
        loadGuide()
        describe(chosen: fresh)
    }

    private func firstPreset() {
        let first = DpiClient.presets(catalog, engine).first ?? [:]
        set(["preset": DpiClient.text(first["id"]), "strategy": DpiClient.text(first["strategy"])])
    }

    private func choose(engine next: String) {
        text = ProfileFormFields.pretty(DpiClient.template(next))
        (shown, blocks, problem, warnings, rough, checkText) = ("", [], "", [], [], "")
        if next != DpiClient.telegram { firstPreset() }
        loadGuide()
        describe(chosen: true)
    }

    private func choose(preset: String) {
        guard preset != value("preset") else { return }
        if preset.isEmpty {
            // The own strategy begins with what was on the screen: it is easier to change than to write.
            set(["preset": "", "strategy": shown.isEmpty ? value("strategy") : shown, "disabled": [String]()])
            return
        }
        set(["preset": preset, "disabled": [String]()])
        describe(chosen: true)
    }

    private func loadGuide() {
        let wanted = engine
        guard wanted != DpiClient.telegram, guideEngine != wanted else { return }
        guideEngine = wanted
        guide = [:]
        Task {
            let answer = await DpiClient.ask("guide", ["engine": wanted])
            if guideEngine == wanted { guide = answer["guide"] as? [String: Any] ?? [:] }
        }
    }

    /// `driver` false: what does not work here is said, whatever the profile asks for on a computer.
    private var fields: [String: Any] { ["engine": engine, "preset": value("preset"), "strategy": value("strategy"), "driver": false] }

    private func describe(chosen: Bool = false) {
        request += 1
        let number = request
        if telegram || value("preset").isEmpty && value("strategy").isEmpty {
            (blocks, problem, warnings, rough) = ([], "", [], [])
            return
        }
        let asked = fields
        Task {
            let answer = await DpiClient.ask("describe", asked)
            if number == request { show(answer, keep: chosen) }
        }
    }

    private func show(_ answer: [String: Any], keep: Bool) {
        problem = DpiClient.text(answer["error"])
        warnings = answer["warnings"] as? [String] ?? []
        rough = answer["rough"] as? [String] ?? []
        guard problem.isEmpty else { return }
        shown = DpiClient.text(answer["strategy"])
        blocks = DpiClient.list(answer["blocks"])
        guard keep else { return }
        let known = Set(blocks.flatMap { block in [DpiClient.text(block["id"])] + DpiClient.list(block["items"]).map { DpiClient.text($0["id"]) } })
        set(["strategy": shown, "disabled": disabled.filter(known.contains)])
    }

    private func change(_ what: [String: Any]) {
        request += 1
        let number = request
        var asked = fields
        asked["change"] = what
        Task {
            let answer = await DpiClient.ask("change", asked)
            guard number == request else { return }
            let error = DpiClient.text(answer["error"])
            if !error.isEmpty { refused = error; return }
            set(["preset": "", "strategy": DpiClient.text(answer["strategy"])])
            show(answer, keep: true)
        }
    }

    /// Shared text says itself whose strategy it is.
    private func take(_ read: [String: Any]) {
        let strategy = DpiClient.text(read["strategy"])
        text = ProfileFormFields.pretty(DpiClient.template(DpiClient.text(read["engine"])))
        set(["strategy": strategy])
        shown = strategy
        loadGuide()
        describe()
    }

    // MARK: the check

    private var check: some View {
        Section {
            let label = PrefLabel(title: checking ? String(localized: "Проверяю…") : telegram ? String(localized: "Проверить Telegram") : String(localized: "Проверить сайт"),
                                  summary: checkText.isEmpty ? String(localized: "Открывает сайт с этими настройками, ничего не сохраняя.") : checkText)
            HStack {
                if telegram {
                    Button { run(DpiClient.telegramSite) } label: { label }.buttonStyle(.plain)
                } else {
                    Menu {
                        ForEach(DpiClient.sites, id: \.self) { site in Button { run(site) } label: { Text(verbatim: site.title) } }
                        Button("Другой сайт…") { typedSite = ""; askingSite = true }
                    } label: { label }.buttonStyle(.plain)
                }
                if checking { ProgressView() }
            }
            .disabled(checking)
            .alert("Проверить сайт", isPresented: $askingSite) {
                TextField("example.com", text: $typedSite).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                Button("Отмена", role: .cancel) {}
                Button("Проверить") {
                    if let site = DpiClient.site(typedSite) { run(site) } else { checkText = String(localized: "Это не сайт.") }
                }
            }
        } header: { Text("Проверка") }.mobileRow()
    }

    private func run(_ site: DpiClient.Site) {
        do {
            let profile = try DpiClient.profile("check", outbound)
            checking = true
            checkText = site.title
            Task {
                let ms = await DpiClient.check(profile, site, settings: store.settings)
                checkText = ms.map { String(localized: "\(site.title) открывается, \($0) мс") } ?? String(localized: "\(site.title) не открывается")
                checking = false
            }
        } catch { checkText = error.localizedDescription }
    }
}

/// A list of things with what each of them does under its name.
private struct DpiChoiceSheet: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let items: [[String: Any]]
    var more: (() -> Void)?
    let done: ([String: Any]) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                        Button { dismiss(); done(item) } label: {
                            let about = DpiClient.text(item["about"])
                            let detail = about.isEmpty ? DpiClient.text(item["detail"]) : about
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: DpiClient.text(item["title"]))
                                if !detail.isEmpty { Text(verbatim: detail).font(.footnote).foregroundStyle(.secondary) }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if let more { Button("Для опытных") { dismiss(); more() } }
                }.mobileRow()
            }
            .mobileForm()
            .navigationTitle(Text(verbatim: title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } } }
        }
    }
}

/// A field for every parameter the core described, the rarer ones under their own heading.
private struct DpiParameterSheet: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let about: String
    let parameters: [[String: Any]]
    /// Filled parameters in the order of the form; a flag has an empty value.
    let done: ([(String, String)]) -> Void
    @State private var values: [String: String]
    @State private var rare: Bool

    init(title: String, about: String, parameters: [[String: Any]], values: [String: String], done: @escaping ([(String, String)]) -> Void) {
        self.title = title
        self.about = about
        self.parameters = parameters
        self.done = done
        _values = State(initialValue: values)
        _rare = State(initialValue: parameters.contains { $0["more"] as? Bool == true && values[DpiClient.text($0["id"])] != nil })
    }

    var body: some View {
        let usual = parameters.filter { $0["more"] as? Bool != true }, more = parameters.filter { $0["more"] as? Bool == true }
        NavigationStack {
            Form {
                if parameters.isEmpty {
                    Section { Text("У этого приёма нет настроек.") } footer: { Text(verbatim: about) }.mobileRow()
                } else if !usual.isEmpty {
                    Section { fields(usual) } footer: { Text(verbatim: about) }.mobileRow()
                }
                if !more.isEmpty {
                    Section {
                        Button { withAnimation { rare.toggle() } } label: {
                            HStack {
                                Text("Дополнительно")
                                Spacer()
                                Image(systemName: rare ? "chevron.up" : "chevron.down").font(.system(size: 13, weight: .semibold)).foregroundStyle(.secondary)
                            }
                        }
                        if rare { fields(more) }
                    } footer: { if usual.isEmpty { Text(verbatim: about) } }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle(Text(verbatim: title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Готово") {
                        dismiss()
                        guard !parameters.isEmpty else { return }
                        done(parameters.compactMap { parameter in
                            let id = DpiClient.text(parameter["id"])
                            guard let typed = values[id]?.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
                            return typed.isEmpty && DpiClient.text(parameter["kind"]) != "flag" ? nil : (id, typed)
                        })
                    }
                }
            }
        }
    }

    private func fields(_ list: [[String: Any]]) -> some View {
        ForEach(Array(list.enumerated()), id: \.offset) { _, parameter in
            let id = DpiClient.text(parameter["id"]), kind = DpiClient.text(parameter["kind"])
            if kind == "flag" {
                Toggle(isOn: Binding(get: { values[id] != nil }, set: { values[id] = $0 ? "" : nil })) { Text(verbatim: DpiClient.text(parameter["title"])) }
            } else {
                field(parameter, id: id, several: kind == "list" || kind == "places")
            }
        }
    }

    private func field(_ parameter: [String: Any], id: String, several: Bool) -> some View {
        let choices = DpiClient.list(parameter["values"])
        let example = DpiClient.text(parameter["example"])
        let typed = Binding(get: { values[id] ?? "" }, set: { values[id] = $0 })
        return VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: DpiClient.text(parameter["title"])).font(.footnote).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                TextField(example.isEmpty ? "" : String(localized: "например, \(example)"), text: typed)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                if !choices.isEmpty {
                    Menu {
                        let now = typed.wrappedValue.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                        ForEach(Array(choices.enumerated()), id: \.offset) { _, choice in
                            let value = DpiClient.text(choice["id"])
                            let label = [value, DpiClient.text(choice["title"])].filter { !$0.isEmpty }.joined(separator: " – ")
                            Button {
                                typed.wrappedValue = !several ? value : (now.contains(value) ? now.filter { $0 != value } : now + [value]).joined(separator: ",")
                            } label: {
                                if now.contains(value) { Label { Text(verbatim: label) } icon: { Image(systemName: "checkmark") } } else { Text(verbatim: label) }
                            }
                        }
                    } label: { Image(systemName: "chevron.up.chevron.down").frame(width: 34, height: 30).contentShape(Rectangle()) }
                }
            }
        }
    }
}

/// The whole strategy as text, with what may be typed next under it.
private struct DpiTextSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    let engine: String
    /// The same engine's text, and a pasted strategy whose engine the core found out.
    let done: (String) -> Void
    let other: ([String: Any]) -> Void
    private let start: String
    @State private var text: String
    @State private var cursor: Int
    @State private var offers: [[String: Any]] = []
    @State private var place = (from: 0, to: 0)
    @State private var problem = ""
    @State private var picking = false

    init(engine: String, start: String, done: @escaping (String) -> Void, other: @escaping ([String: Any]) -> Void) {
        self.engine = engine
        self.start = start
        self.done = done
        self.other = other
        _text = State(initialValue: start)
        _cursor = State(initialValue: (start as NSString).length)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    DpiTextView(text: $text, cursor: $cursor).frame(height: 190)
                    if !problem.isEmpty { Text(verbatim: problem).font(.footnote).foregroundStyle(.red) }
                    HStack {
                        Button("Вставить") { if let pasted = UIPasteboard.general.string { read(pasted) } }
                        Spacer()
                        Button("Из файла") { picking = true }
                        Spacer()
                        Button("Копировать") { UIPasteboard.general.string = text }.disabled(text.isEmpty)
                    }
                    .buttonStyle(.borderless)
                } footer: {
                    Text("Подойдёт строка ByeDPI, параметры zapret2 или весь текст файла .bat.")
                }.mobileRow()
                if !offers.isEmpty {
                    Section("Подсказки") {
                        ForEach(Array(offers.prefix(40).enumerated()), id: \.offset) { _, offer in
                            Button { take(offer) } label: {
                                let about = [DpiClient.text(offer["title"]), DpiClient.text(offer["detail"])].filter { !$0.isEmpty }
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: DpiClient.text(offer["id"])).font(.system(.footnote, design: .monospaced)).foregroundStyle(palette.text)
                                    if !about.isEmpty {
                                        Text(verbatim: about.count == 2 && about[0] == about[1] ? about[0] : about.joined(separator: ". "))
                                            .font(.caption).foregroundStyle(palette.muted)
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle("Текст стратегии")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Готово", action: accept) }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.data, .text]) { result in
                guard case .success(let url) = result else { return }
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url), data.count <= 1 << 20 { read(String(decoding: data, as: UTF8.self)) }
                else { problem = String(localized: "Не удалось прочитать файл.") }
            }
            .task(id: "\(cursor) " + text) { await suggest() }
        }
        .interactiveDismissDisabled(text != start)
    }

    private func suggest() async {
        try? await Task.sleep(nanoseconds: 150_000_000)
        guard !Task.isCancelled else { return }
        let length = (text as NSString).length
        let answer = await DpiClient.ask("complete", ["engine": engine, "strategy": text, "cursor": min(cursor, length)])
        guard !Task.isCancelled else { return }
        let found = answer["complete"] as? [String: Any] ?? [:]
        offers = DpiClient.list(found["items"])
        place = (found["from"] as? Int ?? 0, found["to"] as? Int ?? 0)
    }

    private func take(_ offer: [String: Any]) {
        let word = DpiClient.text(offer["id"]), whole = text as NSString
        let from = min(max(place.from, 0), whole.length), to = min(max(place.to, from), whole.length)
        text = whole.replacingCharacters(in: NSRange(location: from, length: to - from), with: word)
        cursor = from + (word as NSString).length
    }

    private func read(_ pasted: String) {
        Task {
            let answer = await DpiClient.ask("parse", ["strategy": pasted])
            problem = DpiClient.text(answer["error"])
            guard problem.isEmpty else { return }
            if DpiClient.text(answer["engine"]) == engine {
                text = DpiClient.text(answer["strategy"])
                cursor = (text as NSString).length
            } else {
                dismiss()
                other(answer)
            }
        }
    }

    private func accept() {
        let typed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if typed == start.trimmingCharacters(in: .whitespacesAndNewlines) { dismiss(); return }
        Task {
            // A mistake is said here, while the text is still at hand.
            if !typed.isEmpty {
                problem = DpiClient.text(await DpiClient.ask("describe", ["engine": engine, "strategy": typed, "driver": false])["error"])
                guard problem.isEmpty else { return }
            }
            dismiss()
            done(typed)
        }
    }
}

/// A text field that says where its cursor is, in UTF-16 units as the core counts them.
private struct DpiTextView: UIViewRepresentable {
    @Binding var text: String
    @Binding var cursor: Int

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.delegate = context.coordinator
        view.backgroundColor = .clear
        view.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        view.autocapitalizationType = .none
        view.autocorrectionType = .no
        view.smartDashesType = .no
        view.smartQuotesType = .no
        view.spellCheckingType = .no
        view.text = text
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        context.coordinator.parent = self
        guard view.text != text else { return }
        view.text = text
        view.selectedRange = NSRange(location: min(cursor, (text as NSString).length), length: 0)
    }

    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: DpiTextView
        init(_ parent: DpiTextView) { self.parent = parent }

        func textViewDidChange(_ view: UITextView) {
            parent.text = view.text
            parent.cursor = NSMaxRange(view.selectedRange)
        }

        func textViewDidChangeSelection(_ view: UITextView) {
            let now = NSMaxRange(view.selectedRange)
            // While the view is being updated the state may not change.
            DispatchQueue.main.async { if self.parent.text == view.text, self.parent.cursor != now { self.parent.cursor = now } }
        }
    }
}
