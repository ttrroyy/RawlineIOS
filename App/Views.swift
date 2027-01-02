import RawlineCore
import SwiftUI
import CoreImage
import PhotosUI
import UIKit
import UniformTypeIdentifiers

struct LogView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    /// What was read last is there at once; the fresh tail follows.
    private static var last: [LogTail.Line] = []
    @State private var lines = LogView.last
    @State private var loaded = !LogView.last.isEmpty
    @State private var sharing: ShareTarget?
    @State private var saving: LogDocument?
    @State private var searching = false
    @State private var clearing = false
    @State private var choosingDetail = false
    @State private var hiding = false
    @State private var atBottom = true
    @State private var lastSize: UInt64 = .max
    /// The search, as RawlineMobile's: text or a regex, and only warnings and errors.
    @State private var query = ""
    @State private var useRegex = false
    @State private var problemsOnly = false
    @AppStorage("logExportRedact") private var redact = true
    /// "Hide destinations" lasts while the app runs, as on Android.
    @State private var hideDestinations = LogView.hideDestinationsDefault
    static var hideDestinationsDefault = false

    var body: some View {
        // RawlineMobile's LogcatFragment: a card with the log's tail in 12 pt monospace, coloured by level,
        // re-read every second and kept at the bottom unless scrolled up. Only the tail is read (50 KB, off the
        // main thread) and drawn lazily line by line.
        MobileScreen {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        ForEach(shown) { line in
                            Text(line.text)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(color(line.text))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                                .id(line.id)
                        }
                        Color.clear.frame(height: 1).id("end")
                            .onAppear { atBottom = true }
                            .onDisappear { atBottom = false }
                    }
                    .padding(12)
                }
                .scrollIndicators(.hidden)
                .overlay {
                    if loaded, shown.isEmpty {
                        Text(filtering ? "Ничего не найдено" : "Логов пока нет. Здесь появятся события подключения.")
                            .font(.geologica(14)).foregroundStyle(palette.muted).multilineTextAlignment(.center).padding(24)
                    } else if !loaded {
                        MobileSpinner(size: 24)
                    }
                }
                .glass(MobilePalette.card)
                .padding(16)
                .onChange(of: lines.last?.text) { _ in
                    if atBottom { proxy.scrollTo("end", anchor: .bottom) }
                }
                .onAppear { if loaded { proxy.scrollTo("end", anchor: .bottom) } }
                .onChange(of: loaded) { _ in proxy.scrollTo("end", anchor: .bottom) }
            }
        }
        .navigationTitle("Логи")
        .toolbar(.visible, for: .navigationBar)
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button { searching = true } label: { Image(systemName: "text.magnifyingglass") }
                    .accessibilityLabel("Поиск")
                Button { share() } label: { Image(systemName: "paperplane") }
                    .accessibilityLabel("Поделиться журналом")
                Button { clearing = true } label: { Image(systemName: "trash") }
                    .accessibilityLabel("Очистить журнал")
                Menu {
                    Section {
                        Button("Обновить") { Task { lastSize = .max; await reload() } }
                        Button("Сохранить журнал…") { saving = LogDocument(text: exportText()) }
                        Button("Подробность логов") { choosingDetail = true }
                    }
                    Button("Скрывать в журнале") { hiding = true }
                } label: { Image(systemName: "ellipsis.circle") }
            }
        }
        .tint(palette.accent)
        .shareSheet($sharing)
        .sheet(isPresented: $searching) {
            LogSearchSheet(query: query, regex: useRegex, problems: problemsOnly) { text, regex, problems in
                query = text; useRegex = regex; problemsOnly = problems
            }
            .presentationDetents([.medium])
            .mobileThemed()
        }
        .fileExporter(isPresented: Binding(get: { saving != nil }, set: { if !$0 { saving = nil } }),
                      document: saving, contentType: .plainText, defaultFilename: LogView.fileName()) { result in
            if case .failure(let error) = result { store.message = "Не удалось экспортировать журнал: \(error.localizedDescription)" }
            else { store.message = "Журнал сохранён" }
        }
        .confirmationDialog("Очистить журнал", isPresented: $clearing, titleVisibility: .visible) {
            Button("Очистить", role: .destructive) {
                try? Data().write(to: AppGroup.tunnelLogFile)
                Task { lastSize = .max; await reload() }
            }
        } message: { Text("Очистить логи текущего и предыдущего подключения?") }
        .sheet(isPresented: $choosingDetail) {
            ChoiceSheet(title: Text("Подробность логов"), options: LogView.details.map { (Text(verbatim: $0.title), $0.level) },
                        chosen: store.settings.logLevel, note: Text("Применяется при следующем подключении.")) {
                store.settings.logLevel = $0
                store.saveSettings()
            }
            .mobileThemed()
        }
        .sheet(isPresented: $hiding) {
            SwitchSheet(title: Text("Скрывать в журнале")) {
                Toggle("Личные данные", isOn: $redact)
                Toggle("Адреса назначения", isOn: Binding(get: { redact && hideDestinations }, set: {
                    hideDestinations = $0
                    LogView.hideDestinationsDefault = $0
                }))
                .disabled(!redact)
            }
            .mobileThemed()
        }
        .task {
            // Re-read every second while the screen is open, as RawlineMobile does.
            while !Task.isCancelled {
                await reload()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    static let details: [(level: String, title: String)] = [
        ("debug", "Подробные: соединения, маршрутизация и DNS"),
        ("info", "Обычные: основные события"),
        ("error", "Только ошибки"),
        ("panic", "Не записывать журнал"),
    ]

    private var filtering: Bool { !query.isEmpty || problemsOnly }

    private var shown: [LogTail.Line] {
        guard filtering else { return lines }
        let regex = useRegex && !query.isEmpty ? try? NSRegularExpression(pattern: query, options: .caseInsensitive) : nil
        return lines.filter { line in
            if problemsOnly && !Self.isProblem(line.text) { return false }
            if query.isEmpty { return true }
            if let regex {
                return regex.firstMatch(in: line.text, range: NSRange(line.text.startIndex..., in: line.text)) != nil
            }
            return line.text.localizedCaseInsensitiveContains(query)
        }
    }

    static func isProblem(_ text: String) -> Bool {
        text.contains("ERROR") || text.contains("[Error]") || text.contains("WARN") || text.contains("[Warning]") || text.contains("FATAL")
    }

    /// RawlineMobile's colours: info green, warnings amber, errors red; darker by day.
    private func color(_ text: String) -> Color {
        if text.contains("ERROR") || text.contains("[Error]") || text.contains("FATAL") { return .red }
        if text.contains("WARN") || text.contains("[Warning]") {
            return palette.light ? Color(red: 0x85 / 255, green: 0x54 / 255, blue: 0) : Color(red: 1, green: 0xA0 / 255, blue: 0)
        }
        if text.contains("INFO") || text.contains("[Info]") {
            return palette.light ? Color(red: 0x15 / 255, green: 0x65 / 255, blue: 0xC0 / 255) : Color(red: 0x64 / 255, green: 0xB5 / 255, blue: 0xF6 / 255)
        }
        return palette.text
    }

    private func reload() async {
        let url = AppGroup.tunnelLogFile
        let size = ((try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? NSNumber)?.uint64Value ?? 0
        if size == lastSize, loaded { return }
        lastSize = size
        let read = await Task.detached(priority: .userInitiated) { LogTail.read(url, bytes: 50 * 1024) }.value
        lines = read
        Self.last = read
        loaded = true
    }

    private func exportText() -> String {
        let log = (try? String(contentsOf: AppGroup.tunnelLogFile, encoding: .utf8)) ?? ""
        return redact ? Diagnostics.mask(log, destinations: hideDestinations)
            : log.replacingOccurrences(of: "\u{1B}\\[[0-9;]*m", with: "", options: .regularExpression)
    }

    private func share() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(LogView.fileName())
        let text = Diagnostics.report(log: exportText())
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            sharing = ShareTarget(url: url)
        } catch {
            store.message = "Не удалось экспортировать журнал: \(error.localizedDescription)"
        }
    }

    static func fileName() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd-HHmmss"
        return "rawline-log-\(f.string(from: Date())).txt"
    }
}

/// RawlineMobile's log search: what to find, as text or a regex, and only warnings and errors.
struct LogSearchSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var query: String
    @State var regex: Bool
    @State var problems: Bool
    let apply: (String, Bool, Bool) -> Void

    var body: some View {
        NavigationStack {
            Form {
                TextField("Что найти", text: $query)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                Toggle("Регулярное выражение", isOn: $regex)
                Toggle("Только предупреждения и ошибки", isOn: $problems)
                Button("Сбросить") { apply("", false, false); dismiss() }
            }
            .mobileForm()
            .navigationTitle("Поиск")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("OK") { apply(query.trimmingCharacters(in: .whitespaces), regex, problems); dismiss() }
                }
            }
        }
    }
}

struct LogDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

/// The last part of a log file, as lines: at most 512 KB from its end and 4000 lines, each cut at 2000 characters.
enum LogTail {
    struct Line: Identifiable {
        let id: Int
        let text: String
    }

    static func read(_ url: URL, bytes: UInt64 = 512 * 1024, maxLines: Int = 4000) -> [Line] {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? handle.close() }
        let size = (try? handle.seekToEnd()) ?? 0
        let start = size > bytes ? size - bytes : 0
        try? handle.seek(toOffset: start)
        guard let data = try? handle.readToEnd(), !data.isEmpty else { return [] }
        var all = String(decoding: data, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        // Started mid-file: the first line is a piece of one.
        if start > 0, !all.isEmpty { all.removeFirst() }
        while let last = all.last, last.isEmpty { all.removeLast() }
        return all.suffix(maxLines).enumerated().map { index, line in
            // sing-box colours its levels with terminal escapes; the screen colours lines itself.
            let plain = line.contains("\u{1B}[") ? line.replacingOccurrences(of: "\u{1B}\\[[0-9;]*m", with: "", options: .regularExpression) : String(line)
            return Line(id: index, text: plain.count > 2000 ? String(plain.prefix(2000)) + "…" : plain)
        }
    }
}

struct EditorTarget: Identifiable {
    let id = UUID()
    let profile: StoredProfile?
    /// What a new one starts from, as the editor's JSON.
    var start: String?
}

/// RawlineMobile's profile screen (ProfileSettingsActivity): «Имя профиля», then the type's own
/// settings as preference rows (ProtocolForms, or NativeTransportSettingsActivity's for a native
/// transport); the tick applies, the menu edits as JSON or deletes, and leaving with unsaved edits asks
/// first. A profile with no screen of its own (a full config, an unknown type) is edited as JSON.
struct ProfileEditorView: View {
    let original: StoredProfile?
    @StateObject private var read: ProfileFormStart

    init(original: StoredProfile?, start: String? = nil) {
        self.original = original
        _read = StateObject(wrappedValue: ProfileFormStart(original, start))
    }

    var body: some View { ProfileEditorForm(original: original, read: read) }
}

/// What the editor starts with: read once and before its first frame, so it does not open empty.
@MainActor
final class ProfileFormStart: ObservableObject {
    let name: String
    private(set) var text = ""
    private(set) var native = false
    private(set) var stallCheck = false
    private(set) var error: String?

    init(_ original: StoredProfile?, _ start: String? = nil) {
        name = original?.name ?? ""
        if original == nil, let start {
            text = ProfileFormFields.pretty(start)
            return
        }
        if let original, original.type == "urltest" {
            stallCheck = original.stallCheck
            return
        }
        var err: NSError?
        if let original, original.native || original.json.contains("\"carrier\"") {
            let carrier = RliosCarrierEditable(original.json, &err)
            if err == nil, !carrier.isEmpty {
                native = true
                text = ProfileFormFields.pretty(carrier)
                return
            }
            err = nil
        }
        text = RliosEditableJSON(original?.json ?? "{}", &err)
        error = err?.localizedDescription
    }
}

private struct ProfileEditorForm: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.palette) private var palette
    let original: StoredProfile?
    @State private var name: String
    @State private var text: String
    private let loaded: (name: String, text: String)
    /// A native transport: its carrier settings are edited, not an outbound.
    private let native: Bool
    @State private var stallCheck: Bool
    @State private var error: String?
    @State private var editingJSON = false
    @State private var askSave = false
    @State private var askDelete = false

    init(original: StoredProfile?, read: ProfileFormStart) {
        self.original = original
        loaded = (read.name, read.text)
        native = read.native
        _name = State(initialValue: read.name)
        _text = State(initialValue: read.text)
        _stallCheck = State(initialValue: read.stallCheck)
        _error = State(initialValue: read.error)
    }

    private var hasForm: Bool {
        guard let object = ProfileFormFields.object(text) else { return false }
        return isBypass || NativeForms.kind(of: object, native: native) != nil || ProtocolForms.screen(for: object) != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PrefTextRow(title: "Имя профиля", value: $name)
                    if original == nil {
                        Menu {
                            ForEach(ProfileFormFields.templates, id: \.0) { template in
                                Button(template.0) { text = ProfileFormFields.pretty(template.1) }
                            }
                        } label: {
                            PrefLabel(title: "Тип сервера", summary: ProfileFormFields.object(text)?["type"] as? String ?? "Не задано")
                        }
                        .buttonStyle(.plain)
                    }
                }.mobileRow()
                if isAutoSelect {
                    StallCheckSection(on: $stallCheck)
                } else if isBypass {
                    DpiFormFields(text: $text, fresh: original == nil)
                } else if let object = ProfileFormFields.object(text), NativeForms.kind(of: object, native: native) != nil {
                    NativeTransportFields(text: $text, native: native)
                } else {
                    ProfileFormFields(text: $text)
                }
                if let original, TurnChoice.takes(original) { TurnAccountSection(profile: original) }
                if !hasForm && !isAutoSelect {
                    Section {
                        JSONTextEditor(text: $text)
                    } header: {
                        Text("Outbound sing-box или Xray, либо полный конфиг sing-box (JSON)")
                    } footer: {
                        Text("Объект с \"protocol\" — outbound Xray. Объект с \"outbounds\" и \"inbounds\"/\"route\" — полный конфиг: он запускается как есть, со своим TUN.")
                    }.mobileRow()
                }
                if let error {
                    Section { Text(error).foregroundStyle(.red).font(.geologica(14)) }.mobileRow()
                }
            }
            .mobileForm()
            .navigationTitle("Конфигурация профиля")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { leave() } label: { Image(systemName: "xmark") }
                }
                ToolbarItemGroup(placement: .confirmationAction) {
                    Menu {
                        if hasForm {
                            Button { editingJSON = true } label: { Label("Редактировать как JSON", systemImage: "curlybraces") }
                        }
                        if original != nil {
                            Button(role: .destructive) { askDelete = true } label: { Label("Удалить", systemImage: "trash") }
                        }
                    } label: { Image(systemName: "ellipsis") }
                    Button { save() } label: { Image(systemName: "checkmark") }
                        .accessibilityLabel("Применить")
                }
            }
            .confirmationDialog("Есть несохраненные изменения. Сохранить?", isPresented: $askSave, titleVisibility: .visible) {
                Button("Сохранить") { save() }
                Button("Не сохранять", role: .destructive) { dismiss() }
                Button("Отмена", role: .cancel) {}
            }
            .confirmationDialog("Удалить профиль?", isPresented: $askDelete, titleVisibility: .visible) {
                Button("Удалить", role: .destructive) {
                    if let original, let i = store.db.profiles.firstIndex(where: { $0.id == original.id }) {
                        store.delete(at: IndexSet(integer: i), in: store.db.profiles)
                    }
                    dismiss()
                }
                Button("Отмена", role: .cancel) {}
            } message: { Text(name) }
            .sheet(isPresented: $editingJSON) {
                ProfileJSONSheet(text: $text).mobileThemed()
            }
            .interactiveDismissDisabled(dirty)
        }
    }

    private var isBypass: Bool { ProfileFormFields.object(text)?["type"] as? String == "dpi" }

    /// Its servers are not edited here, only its name and the check.
    private var isAutoSelect: Bool { original?.type == "urltest" }

    private var dirty: Bool { name != loaded.name || text != loaded.text || isAutoSelect && stallCheck != original?.stallCheck }

    private func leave() {
        if dirty { askSave = true } else { dismiss() }
    }

    private func save() {
        var err: NSError?
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        let json = isAutoSelect
            ? StoredProfile.groupJSON(original?.json ?? "{}", name: trimmed, stallCheck: stallCheck)
            : native
            ? RliosProfileWithCarrier(original?.json ?? "{}", trimmed, text, &err)
            : RliosProfileFromEditor(trimmed, text, &err)
        if let err {
            error = err.localizedDescription
            return
        }
        do {
            try store.saveEdited(profileJSON: json, replacing: original)
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// «Редактировать как JSON»: the whole document; a valid JSON object replaces the form's.
struct ProfileJSONSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Binding var text: String
    @State private var draft: String
    @State private var invalid = false

    init(text: Binding<String>) {
        _text = text
        _draft = State(initialValue: text.wrappedValue)
    }

    var body: some View {
        NavigationStack {
            JSONTextEditor(text: $draft)
                .padding(.horizontal, 12)
                .navigationTitle("Редактировать как JSON")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Применить") {
                            if ProfileFormFields.object(draft) == nil {
                                invalid = true
                            } else {
                                text = ProfileFormFields.pretty(draft)
                                dismiss()
                            }
                        }
                    }
                }
                .alert("Этот JSON не является допустимым профилем данного типа", isPresented: $invalid) { Button("OK") {} }
        }
    }
}

struct JSONTextEditor: View {
    @Binding var text: String
    var body: some View {
        TextEditor(text: $text)
            .font(.system(.footnote, design: .monospaced))
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .frame(minHeight: 320)
    }
}

/// User rule-sets: remote sing-box rule-sets, each sent direct, through the proxy or blocked.
struct RuleSetsView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var name = ""
    @State private var url = ""
    @State private var action = "direct"

    private static let actions = [("direct", "Напрямую"), ("proxy", "Через прокси"), ("block", "Блокировать")]

    var body: some View {
        Form {
            Section("Списки") {
                if store.settings.ruleSets.isEmpty {
                    Text("Нет списков").foregroundStyle(.secondary)
                }
                ForEach(store.settings.ruleSets) { set in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(set.name.isEmpty ? set.url : set.name)
                        Text(Self.actions.first { $0.0 == set.action }?.1 ?? set.action)
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .onDelete { store.settings.ruleSets.remove(atOffsets: $0) }
                .onMove { store.settings.ruleSets.move(fromOffsets: $0, toOffset: $1) }
            }
            Section("Добавить") {
                TextField("Название", text: $name)
                TextField("https://…/geosite-xxx.srs", text: $url)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                ChoiceRow("Действие", selection: $action, options: Self.actions.map { (Text($0.1), $0.0) })
                Button("Добавить") {
                    store.settings.ruleSets.append(RuleSet(name: name, url: url.trimmingCharacters(in: .whitespaces), action: action))
                    name = ""
                    url = ""
                }
                .disabled(!url.lowercased().hasPrefix("https://"))
            }
        }
        .mobileForm()
        .navigationTitle("Списки правил")
        .toolbar { EditButton() }
        // Saved here too: the screen that opened it may not be watching the settings.
        .onChange(of: store.settings.ruleSets) { _ in store.saveSettings() }
    }
}

/// QR codes in a picture (RawlineMobile's import from a photo), read with Core Image.
enum QRCodes {
    static func read(_ data: Data) -> [String] {
        guard let image = CIImage(data: data, options: [.applyOrientationProperty: true]),
              let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        else { return [] }
        return detector.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    }

    /// A QR code of text (a share link), sharp at any size; nil when the text is too long for one.
    static func make(_ text: String) -> UIImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let cg = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// A server's link as a QR code to scan on another device (RawlineMobile's QR share).
struct ServerQRView: View {
    let title: String
    let link: String?
    /// What the code gives away, when that is not a server.
    var note: LocalizedStringKey = "Ссылка даёт полный доступ к серверу: показывайте код только своим устройствам."
    @Environment(\.dismiss) private var dismiss

    init(profile: StoredProfile) { title = profile.name; link = profile.shareLink }
    init(title: String, link: String) { self.title = title; self.link = link }
    init(title: String, link: String, note: LocalizedStringKey) { self.title = title; self.link = link; self.note = note }

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if let link, let image = QRCodes.make(link) {
                    Image(uiImage: image).interpolation(.none).resizable().scaledToFit()
                        .padding().background(Color.white).cornerRadius(12).padding()
                    Text(note)
                        .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.horizontal)
                    ShareLink(item: link) { Label("Поделиться ссылкой", systemImage: "square.and.arrow.up") }
                } else {
                    Text("Ссылка слишком длинная для QR-кода или её нет.").foregroundStyle(.secondary)
                }
                Spacer()
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Закрыть") { dismiss() } } }
        }
        .presentationDetents([.medium, .large])
    }
}
