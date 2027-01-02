import RawlineCore
import SwiftUI
import UniformTypeIdentifiers

/// A settings form drawn on the palette: the screen's colour behind it, glass-coloured rows, Geologica.
struct MobileForm: ViewModifier {
    @Environment(\.palette) private var palette

    func body(content: Content) -> some View {
        compact(content)
            .scrollContentBackground(.hidden)
            .background(MobileBackdrop())
            .foregroundStyle(palette.text)
            .font(.geologica(16))
            .environment(\.defaultMinListHeaderHeight, 24)
            .environment(\.defaultMinListRowHeight, 44)
    }

    @ViewBuilder private func compact(_ content: Content) -> some View {
        if #available(iOS 17.0, *) {
            content.listSectionSpacing(12)
        } else {
            content
        }
    }
}

extension View {
    func mobileForm() -> some View { modifier(MobileForm()) }
    /// A form row on the palette's solid plate.
    func mobileRow() -> some View { modifier(MobileRowBackground()) }
}

struct MobileRowBackground: ViewModifier {
    @Environment(\.palette) private var palette
    func body(content: Content) -> some View { content.listRowBackground(palette.solid) }
}

/// RawlineMobile's settings screen: one glass card per section, each with its icon in a well.
struct MobileSettingsView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette

    var body: some View {
        MobileScreen {
            ScrollView {
                VStack(spacing: 12) {
                    link("gearshape", "Основные настройки") { GeneralSettingsView() }
                    link("cable.connector", "Настройки TUN и прокси") { TunSettingsView() }
                    link("cpu", "Настройки ядра") { CoreSettingsView() }
                    link("globe", "Настройки DNS") { DNSSettingsView() }
                    link("arrow.triangle.branch", "Настройки маршрутизации") { MobileRoutingView() }
                    link("cloud", "Cloudflare WARP") { WarpView() }
                    link("shuffle", "Обход DPI") { DpiView() }
                    link("list.bullet.rectangle", "Настройки подписок") { SubscriptionSettingsView() }
                    link("bubble.left", "Лаборатория аккаунтов") { AccountLabView() }
                    link("server.rack", "Деплой протоколов") { DeployListView().mobileForm() }
                    link("sparkle", "Внешний вид") { AppearanceView() }
                    link("archivebox", "Резервное копирование и восстановление") { BackupSettingsView() }
                    link("doc.text", "Логи") { LogView() }
                    link("info.circle", "О приложении") { AboutView() }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
        }
        .navigationTitle("Настройки")
        .navigationBarTitleDisplayMode(.large)
        .toolbar(.visible, for: .navigationBar)
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }

    private func link<Destination: View>(_ symbol: String, _ title: LocalizedStringKey, @ViewBuilder destination: @escaping () -> Destination) -> some View {
        NavigationLink { destination().environmentObject(store) } label: { MobileMenuRow(symbol: symbol, title: title) }
            .buttonStyle(PressScale())
    }
}

struct GeneralSettingsView: View {
    @EnvironmentObject private var store: ProfileStore

    var body: some View {
        Form {
            Section {
                ChoiceRow("Уровень журнала", selection: $store.settings.logLevel,
                          options: ["error", "warn", "info", "debug", "trace"].map { (Text(verbatim: $0), $0) })
            }.mobileRow()
            Section {
                Toggle("Подключаться при открытии", isOn: $store.settings.connectOnOpen)
                Toggle("Проверять пинг при открытии", isOn: $store.settings.pingOnOpen)
            } header: { Text("При открытии приложения") }.mobileRow()
            Section {
                Toggle("Kill switch", isOn: $store.settings.killSwitch)
            } footer: {
                Text("Если VPN оборвался или iPhone перезагрузился, iOS поднимет его снова сама, пока вы не отключите его в приложении. Полной блокировки обычным приложениям iOS не даёт: в момент переподключения или смены сервера часть трафика может пройти мимо VPN.")
            }.mobileRow()
            Section {
                ChoiceRow("Адрес проверки", selection: $store.settings.testURL,
                          options: [(Text(verbatim: "Google"), ""), (Text(verbatim: "Gstatic"), "https://www.gstatic.com/generate_204"),
                                    (Text(verbatim: "Cloudflare"), "https://cp.cloudflare.com/generate_204"),
                                    (Text(verbatim: "Apple"), "https://captive.apple.com/hotspot-detect.html")], fallback: Text("Свой"))
                ChoiceRow("Ждать ответа", selection: $store.settings.testTimeout,
                          options: [3, 5, 10, 15].map { (Text("\($0) с"), $0) }, fallback: Text("\(store.settings.testTimeout) с"))
            } header: { Text("Проверка пинга") } footer: {
                Text("По этому адресу измеряется пинг серверов и текущего соединения.")
            }.mobileRow()
            Section {
                Toggle("Статистика туннеля", isOn: $store.settings.stats)
                NavigationLink("Скорость и соединения") { StatsView() }
            } footer: {
                Text("Статистика работает только на этом устройстве (127.0.0.1) под секретным ключом. Изменения применяются при следующем подключении.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Основные настройки")
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }
}

struct TunSettingsView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var sharingQRLink: String?
    @State private var copiedLink = false

    var body: some View {
        Form {
            Section {
                Toggle("IPv6", isOn: $store.settings.ipv6)
                Toggle("Локальная сеть напрямую", isOn: $store.settings.bypassLAN)
                Toggle("Sniffing", isOn: $store.settings.sniff)
                if store.settings.sniff {
                    Toggle("Передавать серверу имя сайта вместо IP", isOn: $store.settings.sniffOverride)
                }
                Toggle("Строгий маршрут", isOn: $store.settings.strictRoute)
                ChoiceRow("MTU", selection: $store.settings.mtu,
                          options: [(Text("Авто (4064)"), 0)] + [1280, 1400, 1500, 4064, 9000].map { (Text(verbatim: "\($0)"), $0) })
            }.mobileRow()
            Section {
                Toggle("Прокси для локальной сети", isOn: $store.settings.lanShare)
                if store.settings.lanShare {
                    LabeledContent("Порт") {
                        TextField("2080", value: $store.settings.lanPort, format: .number.grouping(.never))
                            .keyboardType(.numberPad).multilineTextAlignment(.trailing)
                    }
                    if !(1024...65535).contains(store.settings.lanPort) {
                        Text("Порт должен быть от 1024 до 65535, иначе подключение не запустится").font(.footnote).foregroundStyle(.red)
                    }
                    TextField("Логин (необязательно)", text: $store.settings.lanUser)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("Пароль", text: $store.settings.lanPass)
                    ForEach(LocalAddresses.current(), id: \.self) { address in
                        LabeledContent(address.name, value: "\(address.ip):\(store.settings.lanPort)")
                            .textSelection(.enabled)
                    }
                    Toggle(isOn: $store.settings.lanAutoOff) {
                        Text("Выключать без устройств")
                        Text("Через 10 минут, если никто не подключён, до следующего подключения VPN").font(.footnote).foregroundStyle(.secondary)
                    }
                    Button {
                        showLanShareQR()
                    } label: {
                        Label("Поделиться по QR-коду", systemImage: "qrcode")
                    }
                    .disabled(!(1024...65535).contains(store.settings.lanPort) || LocalAddresses.current().isEmpty)
                }
            } header: {
                Text("Раздача в локальную сеть")
            } footer: {
                Text("SOCKS5 и HTTP на одном порту для других устройств в этой Wi-Fi или на точке доступа iPhone: укажите адрес ниже в настройках прокси устройства или отсканируйте QR-код в Rawline на другом устройстве. Без логина и пароля прокси открыт всем в сети. Включается при следующем подключении.")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Настройки TUN и прокси")
        .onChange(of: store.settings) { _ in store.saveSettings() }
        .sheet(isPresented: Binding(get: { sharingQRLink != nil }, set: { if !$0 { sharingQRLink = nil } })) {
            NavigationStack {
                VStack(spacing: 16) {
                    if let link = sharingQRLink, let qr = QRCodes.make(link) {
                        Image(uiImage: qr).interpolation(.none).resizable().scaledToFit()
                            .frame(maxWidth: 260, maxHeight: 260).padding().background(.white).clipShape(RoundedRectangle(cornerRadius: 16))
                        Text("Отсканируйте QR-код в Rawline на другом устройстве в этой же сети Wi-Fi или на точке доступа.")
                            .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                        Text("Если включили раздачу при работающем VPN, переподключите его.")
                            .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                        Button(copiedLink ? "Скопировано" : "Копировать ссылку") {
                            UIPasteboard.general.string = link
                            copiedLink = true
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .padding()
                .navigationTitle("Раздать VPN (QR)")
                .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Готово") { sharingQRLink = nil } } }
            }
        }
    }

    private func showLanShareQR() {
        guard let ip = LocalAddresses.current().first?.ip else { return }
        // A proxy handed out by a code never stands open to the whole network.
        if store.settings.lanUser.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.settings.lanPass.isEmpty {
            let random = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            store.settings.lanUser = "rawline-" + random.prefix(6)
            store.settings.lanPass = String(random.suffix(16))
        }
        let user = store.settings.lanUser.trimmingCharacters(in: .whitespacesAndNewlines)
        let pass = store.settings.lanPass
        let creds: String
        if !user.isEmpty || !pass.isEmpty {
            let u = user.addingPercentEncoding(withAllowedCharacters: .urlUserAllowed) ?? user
            let p = pass.addingPercentEncoding(withAllowedCharacters: .urlPasswordAllowed) ?? pass
            creds = "\(u):\(p)@"
        } else {
            creds = ""
        }
        let host = ip.contains(":") ? "[\(ip)]" : ip
        let name = UIDevice.current.name.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? "Rawline"
        copiedLink = false
        sharingQRLink = "socks5://\(creds)\(host):\(store.settings.lanPort)#\(name)"
    }
}

struct CoreSettingsView: View {
    @EnvironmentObject private var store: ProfileStore

    var body: some View {
        Form {
            Section {
                Toggle("Дашборд sing-box", isOn: $store.settings.dashboard).disabled(!Dashboard.bundled)
                if store.settings.dashboard { NavigationLink("Открыть дашборд") { DashboardView() } }
            } footer: {
                Text("Дашборд занимает часть памяти туннеля; изменения применяются при следующем подключении.")
            }.mobileRow()
            Section {
                ChoiceRow("Уровень журнала Xray", selection: $store.settings.xrayLogLevel,
                          options: [(Text("Как у sing-box"), "")] + ["error", "warning", "info", "debug", "none"].map { (Text(verbatim: $0), $0) })
            }.mobileRow()
            Section {
                Toggle("Точное время по NTP", isOn: $store.settings.ntp)
                if store.settings.ntp {
                    LabeledContent("Сервер времени") {
                        TextField("time.apple.com", text: $store.settings.ntpServer).multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    }
                }
            } footer: {
                Text("Нужно, если часы iPhone неточны: некоторые протоколы (VMess, Shadowsocks 2022) тогда не подключаются.")
            }.mobileRow()
            Section("Версии") {
                LabeledContent("Ядро", value: RliosCoreVersion())
                LabeledContent("Go", value: RliosGoVersion())
                LabeledContent("Нативные транспорты", value: RliosLinkedCarriers().isEmpty ? "—" : RliosLinkedCarriers())
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Настройки ядра")
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }
}

struct SubscriptionSettingsView: View {
    @EnvironmentObject private var store: ProfileStore

    var body: some View {
        Form {
            Section {
                Toggle("Обновлять подписки при открытии", isOn: $store.settings.updateOnOpen)
                ChoiceRow("Ждать ответа сервера", selection: $store.settings.subscriptionTimeout,
                          options: [10, 20, 30, 60, 120].map { (Text("\($0) с"), $0) }, fallback: Text("\(store.settings.subscriptionTimeout) с"))
                LabeledContent("User-Agent") {
                    TextField("Happ/3.0 Rawline-iOS", text: $store.settings.userAgent).multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
            } footer: {
                Text("Период обновления, свой User-Agent и тайм-аут можно задать и в настройках каждой подписки: они важнее общих.")
            }.mobileRow()
            Section {
                Toggle("Разбивать балансировщики Xray на серверы", isOn: $store.settings.splitBalancers)
            } footer: {
                Text("Конфиг «авто» с балансировщиком Xray добавится отдельными серверами. Иначе это один сервер, который сам выбирает самый быстрый. Действует со следующего обновления подписки.")
            }.mobileRow()
            Section {
                Toggle("Отправлять HWID устройства", isOn: $store.settings.subscriptionHWID)
            } footer: {
                Text("Некоторые провайдеры ограничивают число устройств и требуют заголовки x-hwid, x-device-os, x-ver-os, x-device-model. HWID — идентификатор приложения на этом iPhone.")
            }.mobileRow()
            Section {
                NavigationLink("Подписки и группы") { MobileSubscriptionsView() }
                NavigationLink("Режимы по умолчанию для ретрансляторов") { RelayDefaultsView() }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Настройки подписок")
        .onChange(of: store.settings) { _ in store.saveSettings() }
    }
}

/// RawlineMobile's account lab: the VK and MAX accounts relay profiles take TURN from.
struct AccountLabView: View {
    /// Changes with every sign-in and removal: the list follows it.
    @ObservedObject private var events = AccountEvents.shared
    @ObservedObject private var second = MAXAccountStore.shared
    @State private var removing: TurnChoice?
    /// The tab tapped; until then the first one that has an account.
    @State private var tapped: TurnService?
    @State private var exportPassword = ""
    @State private var exportPrompt = false
    @State private var exportAsQR = false
    @State private var exportChoice: TurnChoice?
    @State private var exportQRPayload: String?
    @State private var exportDoc: AccountTransferDocument?
    @State private var exportingFile = false
    @State private var importingFile = false
    @State private var scanningQR = false
    @State private var importPayload: String?
    @State private var importPassword = ""
    @State private var importPastePrompt = false
    @State private var importPasteText = ""
    @State private var transferAlert: String?

    var body: some View {
        let first = VKAccountStore.linked, slots = second.linkedSlots
        let tab = tapped ?? (first.isEmpty ? .second : .first)
        Form {
            if first.isEmpty, slots.isEmpty {
                Section {
                    Text("Привяжите TURN аккаунт в настройках сервера: Изменить → стрелка у «Источника TURN». После этого он появится здесь.")
                        .foregroundStyle(.secondary)
                }.mobileRow()
            } else {
                Section {
                    Picker("Сервис", selection: Binding(get: { tab }, set: { tapped = $0 })) {
                        ForEach([TurnService.first, .second]) { Text(verbatim: $0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    if tab == .first {
                        if first.isEmpty { none(.first) }
                        ForEach(first, id: \.slot) { store in
                            row(.first(store.slot), service: .first, title: store.title, detail: store.status, failed: store.expired)
                        }
                    } else {
                        if slots.isEmpty { none(.second) }
                        ForEach(slots, id: \.self) { slot in
                            row(.second(slot), service: .second, title: second.title(slot), detail: second.detail(slot))
                        }
                    }
                } footer: {
                    Text("Аккаунты добавляются в настройках сервера: Изменить → стрелка у «Источника TURN». Здесь они остаются, даже если сервер удалить, и доступны всем серверам. Привязка не меняет источник TURN: выберите аккаунт в самом сервере. Что берут новые серверы, задаётся в «Режимах по умолчанию для ретрансляторов». Чтобы удалить аккаунт, смахните его влево.")
                }.mobileRow()
            }
            Section("Перенос привязок") {
                if !first.isEmpty || !slots.isEmpty {
                    Menu {
                        ForEach(first, id: \.slot) { store in
                            Button("\(store.title) → QR-код") { startExport(.first(store.slot), qr: true) }
                            Button("\(store.title) → файл (.rawacc)") { startExport(.first(store.slot), qr: false) }
                        }
                        ForEach(slots, id: \.self) { slot in
                            Button("\(second.title(slot)) → QR-код") { startExport(.second(slot), qr: true) }
                            Button("\(second.title(slot)) → файл (.rawacc)") { startExport(.second(slot), qr: false) }
                        }
                        Button("Все аккаунты → файл (.rawacc)") { startExport(nil, qr: false) }
                    } label: {
                        Label("Экспорт привязок (файл / QR)", systemImage: "qrcode")
                    }
                }
                Menu {
                    Button("Сканировать QR-код") { scanningQR = true }
                    Button("Открыть файл (.rawacc)") { importingFile = true }
                    Button("Вставить код") { importPasteText = ""; importPastePrompt = true }
                } label: {
                    Label("Импорт привязок (файл / QR)", systemImage: "square.and.arrow.down")
                }
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Лаборатория аккаунтов")
        .alert("Пароль для шифрования", isPresented: $exportPrompt) {
            SecureField("Пароль (от 4 символов)", text: $exportPassword)
            Button("Отмена", role: .cancel) {}
            Button("Продолжить") { finishExport() }
        } message: {
            Text("Задайте пароль. Он понадобится при импорте на другом устройстве.")
        }
        .alert("Вставить код привязки", isPresented: $importPastePrompt) {
            TextField("rawline-acc://v1/...", text: $importPasteText)
            Button("Отмена", role: .cancel) {}
            Button("Далее") {
                let trimmed = importPasteText.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { importPassword = ""; importPayload = trimmed }
            }
        }
        .alert("Пароль привязки", isPresented: Binding(get: { importPayload != nil }, set: { if !$0 { importPayload = nil } })) {
            SecureField("Пароль шифрования", text: $importPassword)
            Button("Отмена", role: .cancel) { importPayload = nil }
            Button("Импортировать") { finishImport() }
        } message: {
            Text("Введите пароль, заданный при экспорте.")
        }
        .alert("Перенос привязок", isPresented: Binding(get: { transferAlert != nil }, set: { if !$0 { transferAlert = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(transferAlert ?? "") }
        .fileExporter(isPresented: $exportingFile, document: exportDoc, contentType: .plainText, defaultFilename: "rawline-accounts.rawacc") { res in
            if case .failure(let err) = res { transferAlert = err.localizedDescription }
        }
        .fileImporter(isPresented: $importingFile, allowedContentTypes: [.data, .plainText]) { res in
            switch res {
            case .success(let url):
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    importPassword = ""
                    importPayload = String(decoding: data, as: UTF8.self)
                } else {
                    transferAlert = "Не удалось прочитать файл"
                }
            case .failure(let err):
                transferAlert = err.localizedDescription
            }
        }
        .sheet(isPresented: $scanningQR) {
            QRScannerView { code in
                scanningQR = false
                importPassword = ""
                importPayload = code
            }
        }
        .sheet(isPresented: Binding(get: { exportQRPayload != nil }, set: { if !$0 { exportQRPayload = nil } })) {
            NavigationStack {
                VStack(spacing: 16) {
                    if let payload = exportQRPayload, let qr = QRCodes.make(payload) {
                        Image(uiImage: qr).interpolation(.none).resizable().scaledToFit().frame(maxWidth: 260, maxHeight: 260).padding().background(.white).clipShape(RoundedRectangle(cornerRadius: 16))
                        Button("Копировать код") { UIPasteboard.general.string = payload; transferAlert = "Код скопирован" }
                    } else {
                        Text("Данные слишком велики для QR — используйте экспорт в файл .rawacc").foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                }
                .padding()
                .navigationTitle("QR-код привязки")
                .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Готово") { exportQRPayload = nil } } }
            }
        }
        .confirmationDialog("Удалить аккаунт?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible) {
            Button("Удалить", role: .destructive) {
                // The tab stays when its last account goes.
                if case .second? = removing { tapped = .second } else { tapped = .first }
                if let removing { TurnAccounts.remove(removing) }
            }
            Button("Отмена", role: .cancel) {}
        } message: { Text("Он удалится с этого устройства для всех серверов.") }
    }

    private func startExport(_ choice: TurnChoice?, qr: Bool) {
        exportChoice = choice
        exportAsQR = qr
        exportPassword = ""
        exportPrompt = true
    }

    private func finishExport() {
        do {
            let payload = try AccountTransfer.exportPayload(choice: exportChoice, password: exportPassword)
            if exportAsQR {
                exportQRPayload = payload
            } else {
                exportDoc = AccountTransferDocument(text: payload)
                exportingFile = true
            }
        } catch {
            transferAlert = error.localizedDescription
        }
    }

    private func finishImport() {
        guard let payload = importPayload else { return }
        importPayload = nil
        do {
            let count = try AccountTransfer.importPayload(payload, password: importPassword)
            transferAlert = "Импортировано аккаунтов: \(count)"
        } catch {
            transferAlert = error.localizedDescription
        }
    }

    private func none(_ service: TurnService) -> some View {
        Text("Аккаунтов \(service.title) пока нет").foregroundStyle(.secondary)
    }

    private func row(_ choice: TurnChoice, service: TurnService, title: String, detail: String, failed: Bool = false) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                Text(verbatim: detail).font(.footnote).foregroundStyle(failed ? Color.red : Color.secondary)
            }
        } icon: { Image(systemName: service.symbol) }
        .swipeActions { Button("Удалить", role: .destructive) { removing = choice } }
        .contextMenu { Button(role: .destructive) { removing = choice } label: { Label("Удалить", systemImage: "trash") } }
    }
}

struct AppearanceView: View {
    @AppStorage("uiStyle") private var style = MobileStyle.neutral.rawValue
    @AppStorage("nightMode") private var night = MobileNight.system.rawValue
    @AppStorage("showServerAddress") private var showServerAddress = true
    @Environment(\.palette) private var palette

    /// The theme on the screen while the system's light or dark mode decides it.
    private var inEffect: String {
        Self.themes.first { $0.style == palette.style && ($0.night == .dark) == palette.dark }?.name ?? "Rawline Grey"
    }

    /// RawlineMobile's theme list (qmobile_surface_themes_new): each theme is a style with its own day or night.
    private static let themes: [(name: String, style: MobileStyle, night: MobileNight)] = [
        ("Rawline OLED", .neutral, .dark), ("Rawline White", .neutral, .light),
        ("Rawline Pastel Dark", .pastel, .dark), ("Rawline Pastel Light", .pastel, .light), ("Rawline Grey", .grey, .dark),
        ("Rawline Winter", .winter, .dark),
    ]

    private var theme: Binding<Int> {
        Binding(get: {
            // Following the system (the stored default) matches no theme of the list: none is ticked, so
            // each one, Rawline OLED too, can be picked.
            Self.themes.firstIndex { $0.style.rawValue == style && $0.night.rawValue == night } ?? -1
        }, set: { index in
            guard Self.themes.indices.contains(index) else { return }
            style = Self.themes[index].style.rawValue
            night = Self.themes[index].night.rawValue
        })
    }

    var body: some View {
        Form {
            Section("Внешний вид") {
                ChoiceRow("Тема", selection: theme, options: Self.themes.indices.map { (Text(verbatim: Self.themes[$0].name), $0) },
                          fallback: Text(verbatim: inEffect))
                NavigationLink { MobileLayoutEditorView() } label: { Text("Редактировать интерфейс") }
                Toggle("Показывать адрес сервера", isOn: $showServerAddress)
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Внешний вид")
    }
}

struct BackupSettingsView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var sharing: ShareTarget?
    @State private var importing = false

    var body: some View {
        Form {
            Section {
                Button { sharing = store.exportBackup().map(ShareTarget.init) } label: { Label("Сохранить резервную копию", systemImage: "square.and.arrow.up") }
                Button { sharing = store.exportRwlBackup().map(ShareTarget.init) } label: {
                    Label("Копия для Android и компьютера (.rwlbackup)", systemImage: "square.and.arrow.up.on.square")
                }
                Button { importing = true } label: { Label("Восстановить (.json, .rwlbackup)", systemImage: "clock.arrow.circlepath") }
            }.mobileRow()
            Section { NavigationLink("WebDAV") { WebDAVView().mobileForm() } }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("Резервное копирование и восстановление")
        .shareSheet($sharing)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data, .json], allowsMultipleSelection: false) { result in
            guard case .success(let urls) = result, let url = urls.first else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if !store.restoreIfBackup(url) { store.message = String(localized: "Это не резервная копия Rawline") }
        }
    }
}

struct AboutView: View {
    var body: some View {
        Form {
            // RawlineMobile's settings_about: version, core, source and licence.
            Section {
                LabeledContent("Версия", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—")
                LabeledContent("RawlineCore", value: RliosCoreVersion())
                Link(destination: URL(string: "https://github.com/ttrroyy/RawlineIOS")!) {
                    LabeledContent("Исходный код", value: "github.com/ttrroyy/RawlineIOS")
                }
                LabeledContent("Лицензия", value: "GNU General Public License v3.0")
            }.mobileRow()
        }
        .mobileForm()
        .navigationTitle("О приложении")
    }
}

/// The subscriptions and groups (RawlineMobile's group screen): each one a glass card.
struct MobileSubscriptionsView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    @State private var adding = false
    @State private var url = ""
    @State private var openSwipe: UUID?
    @State private var qr: QRLink?
    @State private var order = ReorderList()
    @State private var settingsOf: Subscription?

    var body: some View {
        order.ids = store.db.subscriptions.map(\.id)
        order.move = { store.moveSubscription($0, to: $1) }
        order.spacing = 10
        return MobileScreen {
            ScrollView {
                VStack(spacing: 10) {
                    ForEach(store.db.subscriptions) { sub in
                        SwipeRow(id: sub.id, open: $openSwipe,
                                 leading: [SwipeAction(symbol: "arrow.triangle.2.circlepath", color: Color(red: 36 / 255, green: 171 / 255, blue: 85 / 255)) {
                                     Task { await store.update(sub) }
                                 }] + SubscriptionSwipe.leading(sub, store: store) { qr = $0 },
                                 trailing: SubscriptionSwipe.trailing(sub, store: store)) {
                            // Opened by a tap only: a swipe that ends on the row does not open its settings.
                            Button { if !SwipeGesture.justSwiped { settingsOf = sub } } label: {
                                MobileMenuRow(symbol: "list.bullet.rectangle", title: "\(sub.name)", subtitle: subtitle(sub))
                            }
                            .buttonStyle(PressScale())
                        }
                        .reorderable(sub.id, in: order)
                    }
                    Button { adding = true } label: {
                        Text("Добавить подписку").font(.geologica(16, .bold)).foregroundStyle(palette.text)
                            .frame(maxWidth: .infinity).frame(height: 56).glass(MobilePalette.card)
                    }
                    .buttonStyle(PressScale())
                }
                .padding(16)
            }
            .refreshable { await store.updateAll() }
        }
        .navigationTitle("Подписки")
        .toolbar(.visible, for: .navigationBar)
        .navigationDestination(isPresented: Binding(get: { settingsOf != nil }, set: { if !$0 { settingsOf = nil } })) {
            if let sub = settingsOf { SubscriptionView(sub: sub).mobileForm() }
        }
        .sheet(item: $qr) { ServerQRView(title: $0.title, link: $0.link).mobileThemed() }
        .alert("Ссылка на подписку", isPresented: $adding) {
            TextField("https://…", text: $url).textInputAutocapitalization(.never)
            Button("Добавить") { let u = url; url = ""; Task { await store.importText(u) } }
            Button("Отмена", role: .cancel) {}
        }
    }

    private func subtitle(_ sub: Subscription) -> String {
        if let error = sub.lastError { return error }
        let count = store.count(sub.id.uuidString)
        var parts = [String(localized: "Серверов: \(count)")]
        if let updated = sub.updated { parts.append(updated.formatted(date: .numeric, time: .shortened)) }
        return parts.joined(separator: " · ")
    }
}

/// This device's IPv4 addresses on Wi-Fi (en0) and its hotspot (bridge100), for the LAN proxy.
enum LocalAddresses {
    struct Address: Hashable {
        let name: String
        let ip: String
    }

    static func current() -> [Address] {
        var out: [Address] = []
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return out }
        defer { freeifaddrs(list) }
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            guard let addr = entry.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: entry.ifa_name)
            let label: String
            if name == "en0" { label = String(localized: "Wi-Fi") } else if name.hasPrefix("bridge") { label = String(localized: "Точка доступа") } else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                out.append(Address(name: label, ip: String(cString: host)))
            }
        }
        return out
    }
}
