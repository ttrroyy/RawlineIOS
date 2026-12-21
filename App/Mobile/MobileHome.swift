import PhotosUI
import RawlineCore
import SwiftUI
import UniformTypeIdentifiers

/// RawlineMobile's home screen (MobileHomeFragment, the new style): the corner menu and settings, the group picker and
/// the plus, the connect orb with its captions, the current connection's check and speed, then the chosen group's
/// servers as glass rows with their swipe actions.
struct MobileHomeView: View {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.palette) private var palette
    /// "" for the user's own servers, else a subscription's id.
    @AppStorage("homeGroup") private var groupID = ""
    @AppStorage("pinnedProfiles") private var pinnedRaw = ""

    @StateObject private var stats = StatsModel()
    @ObservedObject private var routes = RouteProfileStore.shared
    @ObservedObject private var layout = MobileHomeLayout.shared
    @State private var path = NavigationPath()
    @State private var memory: TunnelMemory?
    @State private var transports: [TransportState] = []
    @State private var captcha: CaptchaRequest?
    @State private var openConnect: OpenConnectChallenge?
    @State private var dismissedOpenConnect = ""
    /// The captcha just answered: the tunnel may still report it until the answer reaches it.
    @State private var answeredCaptcha = ""
    @State private var showingImport = false
    @State private var importText = ""
    @State private var editing: EditorTarget?
    @State private var testingServer: StoredProfile?
    @State private var checkingHashes: StoredProfile?
    @State private var sharingQR: StoredProfile?
    @State private var choosingWarp = false
    @State private var buildingGroup = false
    @State private var scanning = false
    @State private var qrPhoto: PhotosPickerItem?
    @State private var pickingQRPhoto = false
    @State private var importingFile = false
    @State private var sharing: ShareTarget?
    @State private var groupMenu = false
    @State private var routeMenu = false
    @State private var newRoute: RouteProfileModel?
    @State private var openGroupSwipe: UUID?
    @State private var draggingRow: UUID?
    @State private var groupQR: QRLink?
    @State private var openSwipe: UUID?
    @State private var confirmDelete: StoredProfile?

    enum Route: Hashable { case settings, routing, subscriptions, stats, logs, autoSelect, subscription(UUID) }

    private var subscription: Subscription? { store.db.subscriptions.first { $0.id.uuidString == groupID } }
    private var groupTitle: String { subscription?.name ?? String(localized: "Список серверов") }
    private var pinned: Set<String> { Set(pinnedRaw.split(separator: ",").map(String.init)) }

    private var profiles: [StoredProfile] {
        var list = store.db.profiles.filter { ($0.group ?? "") == groupID }
        // A subscription sorted by ping: tested servers fastest first, unreachable and untested after (stable).
        if subscription?.sortRule == 1 {
            func key(_ p: StoredProfile) -> Int {
                guard let ms = store.latency[p.id] else { return Int.max }
                return ms > 0 ? ms : Int.max - 1
            }
            list = list.enumerated().sorted { a, b in
                let ka = key(a.element), kb = key(b.element)
                return ka != kb ? ka < kb : a.offset < b.offset
            }.map(\.element)
        }
        let pins = pinned
        return list.filter { pins.contains($0.id.uuidString) } + list.filter { !pins.contains($0.id.uuidString) }
    }

    var body: some View {
        NavigationStack(path: $path) {
            MobileScreen {
                if wide { wideBody } else { narrowBody }
            }
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: Route.self) { route in
                switch route {
                case .settings: MobileSettingsView()
                case .routing: MobileRoutingView()
                case .subscriptions: MobileSubscriptionsView()
                case .stats: StatsView()
                case .logs: LogView()
                case .autoSelect: AutoSelectView()
                case .subscription(let id):
                    if let sub = store.db.subscriptions.first(where: { $0.id == id }) { SubscriptionView(sub: sub) }
                }
            }
            .task(id: vpn.status) { await poll() }
            .onChange(of: vpn.status) { status in
                // A new connection (or none) has another exit: the last check no longer holds.
                if status != .connected { store.clearCurrentConnection() }
                if status == .connected, store.settings.stats { stats.start(secret: store.settings.apiSecret) } else { stats.stop() }
            }
            .onAppear {
                ProfileStoreSaver.store = store
                if vpn.status == .connected, store.settings.stats { stats.start(secret: store.settings.apiSecret) }
                if !groupID.isEmpty, subscription == nil { groupID = "" }
            }
            .modifier(importSheets)
            .sheet(isPresented: $groupMenu) { groupSheet }
            .sheet(isPresented: $routeMenu) { routeSheet }
            .sheet(item: $newRoute) { profile in NavigationStack { RouteProfileEditor(profile: profile) }.mobileThemed() }
            .sheet(item: $openConnect) { challenge in
                OpenConnectAuthView(challenge: challenge) { values, cancel in
                    dismissedOpenConnect = challenge.challenge.id
                    openConnect = nil
                    Task {
                        if let error = await vpn.replyOpenConnectAuth(challenge, values: values, cancel: cancel) { vpn.lastError = error }
                    }
                }
                // A swipe down would answer nothing and the next poll would open it again: "Отмена" answers.
                .interactiveDismissDisabled()
            }
            .sheet(item: $captcha) { request in
                CaptchaView(request: request) { result in
                    answeredCaptcha = request.id
                    captcha = nil
                    Task { await vpn.submitCaptcha(result) }
                }
                // As above: "Отмена" tells the transport (error:closed), a swipe would not.
                .interactiveDismissDisabled()
            }
            .confirmationDialog("Удалить сервер?", isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } }),
                                titleVisibility: .visible) {
                Button("Удалить", role: .destructive) {
                    if let p = confirmDelete, let i = store.db.profiles.firstIndex(of: p) { store.delete(at: IndexSet(integer: i), in: store.db.profiles) }
                    confirmDelete = nil
                }
            } message: { Text(confirmDelete?.name ?? "") }
            .overlay(alignment: .bottom) { toast }
        }
    }

    // MARK: layouts

    @Environment(\.horizontalSizeClass) private var widthClass
    @Environment(\.verticalSizeClass) private var heightClass

    /// iPad at full width (either orientation) and phones on their side: the computer layout of Rawline and
    /// RawlineMobile's landscape — the buttons and the connect control in a column on the left, the servers
    /// at the full height on the right. iPad split view narrower than that keeps the phone layout.
    private var wide: Bool { widthClass == .regular || heightClass == .compact }

    /// RawlineMobile's MobileHomeLayout: from the top edge the parts that stay on the screen, the list's title
    /// (unless it scrolls), then those that scroll away with the list; under the list the bottom parts mirrored.
    private var narrowBody: some View {
        let top = layout.top(wide: false)
        let headerJoined = layout.scrolls(.groupHeader, wide: false)
        return VStack(spacing: 0) {
            VStack(spacing: 0) {
                ForEach(top.fixed) { homePart($0) }
                if !headerJoined { groupHeader }
            }
            .padding(.horizontal, 16)
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(top.moving) { homePart($0) }
                    if headerJoined { groupHeader }
                    rows
                    diagnostics
                    Spacer(minLength: 40)
                }
                .padding(.horizontal, 16)
            }
            .bouncesWhenLonger()
            if !layout.below.isEmpty {
                VStack(spacing: 0) { ForEach(layout.below) { homePart($0) } }
                    .padding(.horizontal, 16).padding(.bottom, 8)
            }
        }
    }

    private var wideBody: some View {
        HStack(alignment: .top, spacing: 16) {
            GeometryReader { box in
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 0) {
                        ForEach(layout.order.filter { !layout.isBottom($0) && layout.visible($0) }) { homePart($0) }
                        Spacer(minLength: 20)
                        diagnostics
                        ForEach(layout.below) { homePart($0) }
                    }
                    .frame(minHeight: box.size.height)
                }
            }
            .frame(width: heightClass == .compact ? 300 : 360)
            VStack(spacing: 0) {
                if !layout.scrolls(.groupHeader, wide: true) { groupHeader }
                // A list that fits stays put (RawlineMobile's RecyclerView); a longer one scrolls. Subscriptions
                // update from the refresh button, as there: the list has no pull-to-refresh.
                ScrollView {
                    VStack(spacing: 0) {
                        if layout.scrolls(.groupHeader, wide: true) { groupHeader }
                        rows
                        Spacer(minLength: 40)
                    }
                }
                .bouncesWhenLonger()
            }
        }
        .padding(.horizontal, 16)
    }

    @ViewBuilder private func homePart(_ part: LayoutPart) -> some View {
        switch part {
        case .tiles: tilesPart
        case .chip: chipPart
        case .control: controlPart
        case .groupHeader: groupHeader
        }
    }

    // MARK: parts

    private var tilesPart: some View { topBar.padding(.top, 8) }
    private var chipPart: some View { groupBar.padding(.top, 14) }
    private var controlPart: some View { VStack(spacing: 0) { orb; connectionLine } }

    @ViewBuilder private var diagnostics: some View {
        if let error = vpn.lastError {
            Text(error).font(.geologica(13)).foregroundStyle(palette.bad).multilineTextAlignment(.center)
                .padding(.horizontal, 24).padding(.top, 12)
        }
        // The steps go in the caption under the orb; only a transport's failure stays here.
        ForEach(transports.filter { !$0.error.isEmpty }, id: \.self) { state in
            Text(state.text).font(.geologica(12)).monospacedDigit().foregroundStyle(palette.bad)
                .multilineTextAlignment(.center).padding(.horizontal, 24)
        }
    }

    // MARK: top

    @ViewBuilder private var topBar: some View {
        if layout.extendedTiles { tileBar } else { cornerBar }
    }

    /// RawlineMobile's tile bar: settings and the quick tiles left on it, spanning the row.
    private var tileBar: some View {
        HStack(spacing: 8) {
            GlassIconButton(symbol: "gearshape", size: layout.tile, symbolSize: layout.compactTiles ? 20 : 24) { go(.settings) }
                .frame(maxWidth: .infinity)
            if !layout.hiddenTiles.contains("route") {
                Button { routeMenu = true } label: { tileLabel("arrow.triangle.branch") }.frame(maxWidth: .infinity)
            }
            if !layout.hiddenTiles.contains("groups") {
                Menu {
                    Button { Task { await store.updateAll() } } label: { Label("Обновить все подписки", systemImage: "arrow.triangle.2.circlepath") }
                    Button { go(.subscriptions) } label: { Label("Управление группами", systemImage: "list.bullet.rectangle") }
                    Button { showingImport = true } label: { Label("Новая подписка", systemImage: "plus") }
                } label: { tileLabel("list.bullet.rectangle") }
                .frame(maxWidth: .infinity)
            }
        }
    }

    private func tileLabel(_ symbol: String) -> some View {
        Image(systemName: symbol).font(.system(size: layout.compactTiles ? 20 : 24)).foregroundStyle(palette.text)
            .frame(maxWidth: .infinity).frame(height: layout.tile).glass(layout.tile / 2)
    }

    private var cornerBar: some View {
        HStack {
            Menu {
                Button { go(.routing) } label: { Label("Быстрое переключение маршрутизации", systemImage: "arrow.triangle.branch") }
                Button { go(.subscriptions) } label: { Label("Подписки и группы", systemImage: "list.bullet.rectangle") }
                Button { go(.stats) } label: { Label("Скорость и соединения", systemImage: "chart.xyaxis.line") }
                Button { go(.logs) } label: { Label("Журнал", systemImage: "doc.plaintext") }
                if store.selected?.type == "urltest" {
                    Button { go(.autoSelect) } label: { Label("Состояние автовыбора", systemImage: "bolt.horizontal.circle") }
                }
            } label: {
                Image(systemName: "ellipsis").font(.system(size: 22, weight: .semibold)).foregroundStyle(palette.text)
                    .frame(width: layout.tile, height: layout.tile).glass(layout.tile / 2)
            }
            Spacer()
            Text("Rawline").font(.geologica(22, .bold))
            Spacer()
            GlassIconButton(symbol: "gearshape", size: layout.tile, symbolSize: layout.compactTiles ? 22 : 26) { go(.settings) }
        }
    }

    private var groupBar: some View {
        HStack(spacing: 10) {
            Button { groupMenu = true } label: {
                HStack {
                    Text(groupTitle).font(.geologica(19, .bold)).lineLimit(1)
                    Spacer()
                    Image(systemName: "chevron.down").font(.system(size: 18)).foregroundStyle(palette.text)
                }
                .padding(.horizontal, 18)
                .frame(height: layout.tile)
                .glass(layout.tile / 2)
            }
            .buttonStyle(PressScale())
            Menu { addMenu } label: {
                Image(systemName: "plus").font(.system(size: 26, weight: .light)).foregroundStyle(palette.text)
                    .frame(width: layout.tile, height: layout.tile).glass(layout.tile / 2)
            }
        }
    }

    @ViewBuilder private var addMenu: some View {
        Button { if let text = UIPasteboard.general.string { Task { await store.importText(text) } } } label: { Label("Из буфера обмена", systemImage: "doc.on.clipboard") }
        Button { scanning = true } label: { Label("Сканировать QR", systemImage: "qrcode.viewfinder") }
        Button { pickingQRPhoto = true } label: { Label("QR с фото", systemImage: "photo") }
        Button { importingFile = true } label: { Label("Из файла", systemImage: "doc") }
        Button { showingImport = true } label: { Label("Ввести ссылку или подписку", systemImage: "link") }
        Button { editing = EditorTarget(profile: nil) } label: { Label("Вручную", systemImage: "square.and.pencil") }
        Button { choosingWarp = true } label: { Label("Cloudflare WARP", systemImage: "cloud") }.disabled(store.registeringWarp)
        Button { buildingGroup = true } label: { Label("Цепочка или автовыбор", systemImage: "point.3.connected.trianglepath.dotted") }
            .disabled(store.db.profiles.isEmpty)
        Button {
            UIPasteboard.general.string = "[" + store.db.profiles.map(\.json).joined(separator: ",") + "]"
            store.message = String(localized: "JSON всех серверов скопирован")
        } label: { Label("Копировать JSON всех", systemImage: "curlybraces") }
    }

    private var groupSheet: some View {
        MobileScreen {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Группы").font(.geologica(22, .bold)).padding(.horizontal, 6).padding(.top, 28).padding(.bottom, 6)
                    groupChoice(id: "", title: String(localized: "Список серверов"), count: store.db.profiles.filter { $0.group == nil }.count)
                    ForEach(store.db.subscriptions) { sub in
                        // Swiped right: the ways to share it; left: delete (RawlineMobile's group picker).
                        SwipeRow(id: sub.id, open: $openGroupSwipe,
                                 leading: SubscriptionSwipe.leading(sub, store: store) { groupQR = $0 },
                                 trailing: SubscriptionSwipe.trailing(sub, store: store) { if groupID == sub.id.uuidString { groupID = "" } }) {
                            groupChoice(id: sub.id.uuidString, title: sub.name, count: store.db.profiles.filter { $0.group == sub.id.uuidString }.count)
                        }
                        .reorderable(sub.id, dragging: $draggingRow) { store.moveSubscription($0, to: $1) }
                    }
                    HStack(spacing: 12) {
                        Button { groupMenu = false; showingImport = true } label: {
                            Text("Добавить подписку").font(.geologica(15, .bold)).frame(maxWidth: .infinity).frame(height: 52).glass()
                        }
                        Button { groupMenu = false; go(.subscriptions) } label: {
                            Text("Управление").font(.geologica(15, .bold)).frame(maxWidth: .infinity).frame(height: 52).glass()
                        }
                    }
                    .buttonStyle(PressScale())
                    .foregroundStyle(palette.text)
                    .padding(.top, 6)
                }
                .padding(.horizontal, 14)
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .sheet(item: $groupQR) { ServerQRView(title: $0.title, link: $0.link).mobileThemed() }
    }

    private func groupChoice(id: String, title: String, count: Int) -> some View {
        Button { groupID = id; groupMenu = false } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.geologica(17, .bold))
                    Text("Серверов: \(count)").font(.geologica(13)).foregroundStyle(palette.muted)
                }
                Spacer()
                if id == groupID { Image(systemName: "checkmark").foregroundStyle(palette.accent) }
            }
            .padding(.horizontal, 18).frame(height: 66)
            .glass(MobilePalette.row, tint: id == groupID ? palette.accent : nil)
        }
        .buttonStyle(PressScale())
        .foregroundStyle(palette.text)
    }

    // MARK: orb

    private var connected: Bool { vpn.status == .connected }
    private var connecting: Bool { [.connecting, .reasserting, .disconnecting].contains(vpn.status) }

    private var orb: some View {
        VStack(spacing: 6) {
            OrbButton(connected: connected, connecting: connecting,
                      enabled: connected || connecting || (store.selected != nil && store.selected?.supported != false), action: toggle)
                .frame(width: layout.orbSize, height: layout.orbSize)
                .padding(.top, 10)
            .padding(.bottom, -layout.orbSize * 0.26)
            // RawlineMobile's orb text: the status 13, the time 16 bold, the subscription and server 12.
            Text(caption)
                .font(.geologica(13)).foregroundStyle(palette.muted)
                .contentTransition(.opacity)
                .id(caption)
                .transition(.opacity)
            if connected, let since = vpn.connectedDate {
                TimelineView(.periodic(from: since, by: 1)) { context in
                    Text(Self.elapsed(context.date.timeIntervalSince(since))).font(.geologica(16, .bold)).monospacedDigit()
                }
                .transition(.opacity.combined(with: .scale(scale: 0.9)))
            }
            if let selected = store.selected {
                // The subscription, then the server with its flag (RawlineMobile's orb: group and server lines).
                let group = selected.group.flatMap { g in store.db.subscriptions.first { $0.id.uuidString == g }?.name } ?? String(localized: "Список серверов")
                // One line, "subscription  ·  server", as RawlineMobile draws it; two lines only when it does not fit.
                let split = CountryFlags.split(selected.name)
                let server = HStack(spacing: 5) {
                    FlagBadge(flag: split.flag).frame(width: 13, height: 13)
                    Text(split.rest).foregroundStyle(palette.text).lineLimit(1)
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 0) {
                        Text(group + "  ·  ").foregroundStyle(palette.muted).lineLimit(1).fixedSize()
                        server.fixedSize()
                    }
                    VStack(spacing: 3) {
                        Text(group).foregroundStyle(palette.muted).lineLimit(1)
                        server
                    }
                }
                .font(.geologica(12))
                .padding(.horizontal, 24)
            }
            if connected, let memory {
                Label(memory.text, systemImage: "cpu")
                    .labelStyle(TightLabel())
                    .font(.geologica(12)).monospacedDigit().foregroundStyle(palette.muted)
            }
            if connected, store.selected?.type == "urltest" {
                Button { go(.autoSelect) } label: {
                    Label("Автовыбор: состояние", systemImage: "bolt.horizontal.circle").font(.geologica(14))
                }
                .foregroundStyle(palette.accent)
                .disabled(!store.settings.stats)
            }
        }
        .frame(maxWidth: .infinity)
        // The caption, the timer and the memory line fade in and out with the state, as the orb eases.
        .animation(.easeInOut(duration: 0.25), value: vpn.status)
        .animation(.easeInOut(duration: 0.25), value: caption)
    }

    /// RawlineMobile's caption under the orb: the native transport's step while it connects (MRTT and CSQTT in
    /// their original apps' words), then "connected"; "stopping" while it goes down.
    private var caption: String {
        if vpn.status == .disconnecting { return String(localized: "Выключение…") }
        guard connected || connecting else { return String(localized: "Нажмите для подключения") }
        if let state = transports.first(where: { $0.error.isEmpty }) {
            let steps = ["mrtt", "csqtt"].contains(state.kind)
            switch state.stage {
            case "authorizing": return steps ? String(localized: "Получение TURN-кредов") : String(localized: "Авторизация «Первый мессенджер Пашки»…")
            case "captcha": return steps ? String(localized: "Решение Smart Captcha") : String(localized: "Подтверждение «Первый мессенджер Пашки»…")
            case "waiting_vk": return String(localized: "Ожидание «Первый мессенджер Пашки»…")
            case "connecting": return steps ? String(localized: "Подключение через TURN") : String(localized: "Подключение…")
            case "handshake": return steps ? String(localized: "Handshake с сервером") : String(localized: "Подключение…")
            case "workers": return steps ? String(localized: "Активация воркеров") : String(localized: "Подключение…")
            case "reconnecting": return String(localized: "Переподключение…")
            case "preparing": return String(localized: "Подключение…")
            default: break
            }
        }
        if vpn.status == .reasserting { return String(localized: "Переподключение…") }
        return connected ? String(localized: "Подключено") : String(localized: "Подключение…")
    }

    static func elapsed(_ t: TimeInterval) -> String {
        let s = max(0, Int(t))
        return String(format: "%02d:%02d:%02d", s / 3600, s / 60 % 60, s % 60)
    }

    @ViewBuilder private var connectionLine: some View {
        HStack(alignment: .center) {
            if connected {
                Button { store.checkCurrentConnection() } label: {
                    // RawlineMobile: "Проверить текущее\nподключение", 12, two lines; here the ping, then the exit.
                    Text(store.currentExit ?? String(localized: "Проверить текущее\nподключение"))
                        .font(.geologica(12)).foregroundStyle(palette.muted).multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Label(Self.rate(stats.down), systemImage: "arrow.down").font(.geologica(15)).foregroundStyle(palette.muted).monospacedDigit()
                Spacer().frame(width: 28)
                Label(Self.rate(stats.up), systemImage: "arrow.up").font(.geologica(15)).foregroundStyle(palette.muted).monospacedDigit()
            }
        }
        .labelStyle(TightLabel())
        .padding(.horizontal, 12)
        .frame(minHeight: connected ? 52 : 40)
    }

    static func rate(_ bytes: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary).replacingOccurrences(of: "bytes", with: "B") + "/s"
    }

    // MARK: group

    private var groupHeader: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(groupTitle).font(.geologica(25))
                    if let updated = subscription?.updated {
                        Text(updated.formatted(date: .numeric, time: .shortened)).font(.geologica(13)).foregroundStyle(palette.muted)
                    }
                    if let error = subscription?.lastError {
                        Text(error).font(.geologica(12)).foregroundStyle(palette.bad).lineLimit(2)
                    }
                }
                .padding(.leading, 18)
                .contentShape(Rectangle())
                // RawlineMobile's MobileSubscriptionSwipe: a sideways swipe on the title moves to the next or
                // previous subscription, a long press opens its settings; without the picker on the screen a tap opens
                // it, with it a double tap opens the subscriptions.
                .onTapGesture(count: layout.chipHidden ? 1 : 2) { if layout.chipHidden { groupMenu = true } else { go(.subscriptions) } }
                .onLongPressGesture { if let subscription { go(.subscription(subscription.id)) } }
                .simultaneousGesture(DragGesture(minimumDistance: 20).onEnded { value in
                    let dx = value.translation.width
                    guard abs(dx) >= 40, abs(dx) > abs(value.translation.height) * 1.2 else { return }
                    let ids = [""] + store.db.subscriptions.map(\.id.uuidString)
                    guard let index = ids.firstIndex(of: groupID) else { return }
                    let next = index + (dx < 0 ? 1 : -1)
                    if ids.indices.contains(next) { withAnimation(.easeInOut(duration: 0.2)) { groupID = ids[next] } }
                })
                Spacer()
                if layout.chipHidden {
                    // The group picker is off the screen: its two buttons sit with the list (as on Android).
                    OutlineIconButton(symbol: "list.bullet") { groupMenu = true }
                    Menu { addMenu } label: {
                        Image(systemName: "plus").font(.system(size: 20)).foregroundStyle(palette.text)
                            .frame(width: 46, height: 46)
                            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.outline, lineWidth: 1))
                    }
                }
                if let subscription {
                    OutlineIconButton(symbol: "rl.refresh", spinning: store.updating.contains(subscription.id)) { Task { await store.update(subscription) } }
                }
                // Pressing it again starts the ping over, as on Android; it tests the servers shown.
                OutlineIconButton(symbol: "rl.test") { store.test(profiles) }
                Menu { groupActions } label: {
                    Image(systemName: "ellipsis").font(.system(size: 20, weight: .semibold)).foregroundStyle(palette.text)
                        .frame(width: 46, height: 46)
                        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.outline, lineWidth: 1))
                }
            }
            Button { routeMenu = true } label: {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.branch").font(.system(size: 14))
                    Text(routingText).font(.geologica(14))
                }
                .foregroundStyle(palette.muted)
            }
            .padding(.leading, 22)
            if let info = subscription?.info, subscription?.showInfoCard != false { quota(info) }
        }
        .padding(.top, 18)
    }

    /// The subscription whose route the tunnel takes: the selected server's (VPNController.routedSettings), not
    /// the group on screen.
    private var routeSubscription: Subscription? {
        guard let group = store.selected?.group else { return nil }
        return store.db.subscriptions.first { $0.id.uuidString == group }
    }
    private var providerLocked: Bool { routeSubscription.map { $0.route != nil && $0.useRoute != false } ?? false }

    private var routingText: String {
        if providerLocked { return String(localized: "Маршрутизация: провайдера") }
        return String(localized: "Маршрутизация: \(routes.currentName)")
    }

    /// RawlineMobile's routePicker: what decides the routing of the subscription in use (when it is not the
    /// client's), then the route profiles one line each, the current one lit — tap to switch, hold to move —
    /// and "Добавить профиль" / "Управление профилями".
    private var routeSheet: some View {
        MobileScreen {
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Маршрутизирующий профиль").font(.geologica(22, .bold)).padding(.horizontal, 6).padding(.top, 28).padding(.bottom, 6)
                    if providerLocked {
                        Button { routeMenu = false; if let routeSubscription { go(.subscription(routeSubscription.id)) } } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Маршрутизация провайдера").font(.geologica(15, .bold))
                                Text("Подписка работает по маршрутизации провайдера. Чтобы выбрать профиль Rawline, выключите её в настройках маршрутизации подписки.")
                                    .font(.geologica(12)).foregroundStyle(palette.muted).multilineTextAlignment(.leading)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16).padding(.vertical, 12)
                            .glass(MobilePalette.row, tint: palette.accent)
                        }
                        .buttonStyle(PressScale())
                        .foregroundStyle(palette.text)
                        .padding(.bottom, 6)
                    }
                    routeChoice(nil, String(localized: "По умолчанию"))
                    ForEach(routes.profiles) { profile in
                        routeChoice(profile.id, profile.name)
                            .reorderable(profile.id, dragging: $draggingRow) { routes.move($0, to: $1) }
                    }
                    HStack(spacing: 12) {
                        Button { routeMenu = false; newRoute = RouteProfileModel(name: String(localized: "Новый профиль")) } label: {
                            Text("Добавить профиль").font(.geologica(14)).frame(maxWidth: .infinity).frame(minHeight: 52).glass()
                        }
                        Button { routeMenu = false; go(.routing) } label: {
                            Text("Управление профилями").font(.geologica(14)).frame(maxWidth: .infinity).frame(minHeight: 52).glass()
                        }
                    }
                    .buttonStyle(PressScale())
                    .foregroundStyle(palette.text)
                    .padding(.top, 12)
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 16)
            }
        }
        // The home screen's own message shows under this sheet.
        .overlay(alignment: .bottom) { toast }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    /// One line, bold, the current one lit; while the provider's routing decides, none is current and all are dimmed.
    private func routeChoice(_ id: UUID?, _ name: String) -> some View {
        let current = !providerLocked && routes.currentID == id
        return Button {
            if providerLocked {
                store.message = String(localized: "Сейчас действует маршрутизация подписки")
                return
            }
            routeMenu = false
            switchRoute(id)
        } label: {
            Text(name).font(.geologica(15, .bold)).lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 16).frame(minHeight: 52)
                .glass(MobilePalette.row, tint: current ? palette.accent : nil)
        }
        .buttonStyle(PressScale())
        .foregroundStyle(palette.text)
        .opacity(providerLocked ? 0.45 : 1)
        .accessibilityValue(current ? Text("Текущий маршрутизирующий профиль") : Text(""))
    }

    /// RouteQuickSwitch.switchTo: the profile becomes current and a running tunnel reloads with it at once.
    private func switchRoute(_ id: UUID?) {
        guard routes.currentID != id else { return }
        routes.currentID = id
        store.message = String(localized: "Маршрутизирующий профиль: \(routes.currentName)")
        if vpn.isActive, let selected = store.selected, selected.supported {
            Task { await vpn.switchTo(profile: selected, settings: store.settings) }
        }
    }

    @ViewBuilder private func quota(_ info: SubscriptionInfo) -> some View {
        HStack(spacing: 8) {
            if let web = info.webURL ?? info.supportURL, let url = URL(string: web), ["http", "https"].contains(url.scheme ?? "") {
                Link(destination: url) { Image(systemName: "info.circle").font(.system(size: 22)) }.foregroundStyle(palette.text)
            } else {
                Image(systemName: "info.circle").font(.system(size: 22))
            }
            Text(Self.usage(info)).font(.geologica(13)).frame(maxWidth: .infinity).frame(height: 30)
                .overlay(RoundedRectangle(cornerRadius: MobilePalette.row).strokeBorder(palette.outline))
        }
        .padding(.horizontal, 10)
        if let expire = info.expire, expire > 0 {
            Text("Истекает: \(Date(timeIntervalSince1970: TimeInterval(expire)).formatted(date: .long, time: .omitted))")
                .font(.geologica(13)).foregroundStyle(palette.muted).padding(.horizontal, 8)
        }
        if let announce = info.announce, !announce.isEmpty {
            Text(announce).font(.geologica(13)).foregroundStyle(palette.muted).lineLimit(3).padding(.horizontal, 8)
        }
    }

    static func usage(_ info: SubscriptionInfo) -> String {
        guard info.hasQuota == true else { return String(localized: "Трафик неизвестен") }
        let used = ByteCountFormatter.string(fromByteCount: (info.upload ?? 0) + (info.download ?? 0), countStyle: .binary)
        let total = (info.total ?? 0) > 0 ? ByteCountFormatter.string(fromByteCount: info.total!, countStyle: .binary) : "∞"
        return "\(used) / \(total)"
    }

    @ViewBuilder private var groupActions: some View {
        if let subscription {
            Button { Task { await store.update(subscription) } } label: { Label("Обновить подписку", systemImage: "arrow.triangle.2.circlepath") }
        }
        Button { store.test(profiles) } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.33percent") }
        if let subscription {
            Button { go(.subscription(subscription.id)) } label: { Label("Настройки", systemImage: "gearshape") }
        }
        Button { store.clearLatency() } label: { Label("Очистить результаты тестов", systemImage: "gauge.with.dots.needle.0percent") }
        if let subscription {
            Button(role: .destructive) { store.removeSubscription(subscription); groupID = "" } label: { Label("Удалить", systemImage: "trash") }
        }
    }

    // MARK: rows

    private var rows: some View {
        VStack(spacing: 6) {
            if profiles.isEmpty {
                Text(subscription == nil ? "Добавьте сервер кнопкой «+»" : "В подписке нет серверов")
                    .font(.geologica(15)).foregroundStyle(palette.muted).padding(.top, 28)
            }
            ForEach(profiles) { profile in
                // RawlineMobile's server swipe: (automatic selection's state,) tests, IP and services, share; pin and delete.
                SwipeRow(id: profile.id, open: $openSwipe, leading: (profile.type == "urltest" ? [
                    SwipeAction(symbol: "chart.xyaxis.line", color: Color(red: 105 / 255, green: 93 / 255, blue: 176 / 255)) { go(.autoSelect) },
                ] : []) + [
                    SwipeAction(symbol: "rl.test", color: Color(red: 36 / 255, green: 171 / 255, blue: 85 / 255)) { store.test(profile) },
                    SwipeAction(symbol: "globe", color: Color(red: 78 / 255, green: 110 / 255, blue: 171 / 255)) { store.ipTest(profile) },
                    SwipeAction.sharing(symbol: "arrowshape.turn.up.right", color: Color(red: 60 / 255, green: 132 / 255, blue: 190 / 255), choices: { shareChoices(profile) }),
                ], trailing: [
                    SwipeAction(symbol: pinned.contains(profile.id.uuidString) ? "pin.slash" : "pin", color: Color(red: 201 / 255, green: 140 / 255, blue: 40 / 255)) { togglePin(profile) },
                    // Deleted at once, as on Android: the swipe and the button are already two steps.
                    SwipeAction(symbol: "trash", color: Color(red: 220 / 255, green: 66 / 255, blue: 61 / 255)) {
                        if let i = store.db.profiles.firstIndex(of: profile) { store.delete(at: IndexSet(integer: i), in: store.db.profiles) }
                    },
                ]) {
                    ServerRow(profile: profile, selected: profile.id == store.selected?.id, latency: store.latency[profile.id],
                              exitInfo: store.exitInfo[profile.id], pinned: pinned.contains(profile.id.uuidString), testing: store.pinging.contains(profile.id), testRun: store.testRun) {
                        editing = EditorTarget(profile: profile)
                    }
                    .onTapGesture { if !SwipeGesture.justSwiped { choose(profile) } }
                    .contextMenu { profileMenu(profile) }
                }
                .reorderable(profile.id, dragging: $draggingRow, compatible: { a, b in
                    pinned.contains(a.uuidString) == pinned.contains(b.uuidString)
                }) { store.moveProfile($0, to: $1) }
            }
        }
        .padding(.top, 10)
    }

    /// RawlineMobile's shareProfile: the link, its QR code and the JSON, in the swipe's place.
    private func shareChoices(_ profile: StoredProfile) -> [SwipeAction] {
        var list: [SwipeAction] = []
        if let link = profile.link {
            list.append(.choice("URL", "link") { copy(link) })
            list.append(.choice(String(localized: "QR-код"), "qrcode") { sharingQR = profile })
        }
        list.append(.choice("JSON", "curlybraces") { copy(Self.pretty(profile.json)) })
        return list
    }

    private func copy(_ value: String) {
        UIPasteboard.general.string = value
        store.message = String(localized: "Скопировано в буфер обмена")
    }

    static func pretty(_ json: String) -> String {
        guard let data = json.data(using: .utf8), let object = try? JSONSerialization.jsonObject(with: data),
              let out = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: out, encoding: .utf8) else { return json }
        return text
    }

    @ViewBuilder private func profileMenu(_ profile: StoredProfile) -> some View {
        Button { editing = EditorTarget(profile: profile) } label: { Label("Изменить", systemImage: "pencil") }.disabled(profile.isGroup)
        Button { store.ipTest(profile) } label: { Label("Узнать IP и страну", systemImage: "globe") }.disabled(!profile.supported)
        Button { store.test(profile) } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.33percent") }.disabled(!profile.supported)
        if ["qwdtt", "wdttplus", "csqtt"].contains(profile.type), !RliosProfileHashes(profile.json).isEmpty {
            Button { checkingHashes = profile } label: { Label("Проверить хеши", systemImage: "checkmark.shield") }
        }
        if let link = profile.link {
            Button { UIPasteboard.general.string = link } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
            Button { sharingQR = profile } label: { Label("QR-код", systemImage: "qrcode") }
        }
        if VKAccountChoice.teamsTypes.contains(profile.type) {
            // Which lab account the profile runs on (RawlineMobile: the account picked in the profile).
            let chosen = VKAccountChoice.slot(for: profile)
            Menu {
                choice("Как в профиле (первый аккаунт или хеши)", chosen == nil) { VKAccountChoice.set(nil, for: profile) }
                choice("«Первый мессенджер Пашки» Teams — гостевые звонки", chosen == 0) { VKAccountChoice.set(0, for: profile) }
                ForEach(VKAccountStore.linked, id: \.slot) { account in
                    choice("Слот \(account.slot): \(account.title)", chosen == account.slot) { VKAccountChoice.set(account.slot, for: profile) }
                }
            } label: { Label("Аккаунт «Первый мессенджер Пашки»", systemImage: "person.crop.circle") }
        }
        if profile.json.contains("\"account\":\"max\""), !MAXAccountStore.shared.linkedSlots.isEmpty {
            let chosen = MAXAccountChoice.slot(for: profile)
            Menu {
                choice("Первый аккаунт", chosen == nil) { MAXAccountChoice.set(nil, for: profile) }
                ForEach(MAXAccountStore.shared.linkedSlots, id: \.self) { slot in
                    choice("«Мессенджер, который ловит даже на парковке» \(slot): группа \(MAXAccountStore.shared.bindings[slot]?.group ?? "")", chosen == slot) { MAXAccountChoice.set(slot, for: profile) }
                }
            } label: { Label("Аккаунт «Мессенджер, который ловит даже на парковке»", systemImage: "person.2.circle") }
        }
        Button { togglePin(profile) } label: {
            Label(pinned.contains(profile.id.uuidString) ? "Открепить" : "Закрепить", systemImage: "pin")
        }
        Button(role: .destructive) { confirmDelete = profile } label: { Label("Удалить", systemImage: "trash") }
    }

    private func choice(_ title: String, _ current: Bool, _ pick: @escaping () -> Void) -> some View {
        Button(action: pick) {
            if current { Label(title, systemImage: "checkmark") } else { Text(title) }
        }
    }

    private func togglePin(_ profile: StoredProfile) {
        var set = pinned
        if set.contains(profile.id.uuidString) { set.remove(profile.id.uuidString) } else { set.insert(profile.id.uuidString) }
        pinnedRaw = set.sorted().joined(separator: ",")
    }

    // MARK: misc

    @ViewBuilder private var toast: some View {
        if let message = store.message {
            Text(message).font(.geologica(14)).foregroundStyle(palette.text)
                .padding(.horizontal, 16).padding(.vertical, 12)
                .background(palette.frosted, in: RoundedRectangle(cornerRadius: MobilePalette.card, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: MobilePalette.card, style: .continuous).strokeBorder(palette.outline))
                .padding(.horizontal, 16).padding(.bottom, 12)
                .onTapGesture { store.message = nil }
                .task(id: message) {
                    try? await Task.sleep(nanoseconds: 4_000_000_000)
                    if store.message == message { store.message = nil }
                }
        }
    }

    private func go(_ route: Route) { path.append(route) }

    /// A tap on a server: it becomes the selected one, and a running tunnel moves to it.
    private func choose(_ profile: StoredProfile) {
        let changed = store.selected?.id != profile.id
        store.select(profile)
        guard changed, vpn.isActive, profile.supported else { return }
        Task { await vpn.switchTo(profile: profile, settings: store.settings) }
    }

    private func toggle() {
        if vpn.isActive {
            vpn.disconnect()
        } else if let profile = store.selected {
            Task { await vpn.connect(profile: profile, settings: store.settings) }
        }
    }

    private func poll() async {
        memory = nil
        transports = []
        while vpn.isActive, !Task.isCancelled {
            // The transports' steps from the start, so the caption follows the connection as it comes up.
            transports = await vpn.transportStatus()
            if vpn.status == .connected { memory = await vpn.memoryStatus() }
            if captcha == nil {
                let request = await vpn.pendingCaptcha()
                if let request, request.id != answeredCaptcha {
                    captcha = request
                } else if request == nil {
                    // The answer reached the tunnel: a new captcha on the same page opens again.
                    answeredCaptcha = ""
                }
            }
            if openConnect == nil, let challenge = await vpn.pendingOpenConnectAuth(), challenge.challenge.id != dismissedOpenConnect {
                openConnect = challenge
            }
            try? await Task.sleep(nanoseconds: vpn.status == .connected ? 2_000_000_000 : 500_000_000)
        }
    }

    private var importSheets: ImportSheets {
        ImportSheets(showingImport: $showingImport, importText: $importText, editing: $editing, testingServer: $testingServer,
                     checkingHashes: $checkingHashes, sharingQR: $sharingQR, choosingWarp: $choosingWarp, buildingGroup: $buildingGroup,
                     scanning: $scanning, qrPhoto: $qrPhoto, pickingQRPhoto: $pickingQRPhoto, importingFile: $importingFile, sharing: $sharing)
    }
}

/// A label with the icon close to its text (the speed figures).
struct TightLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 4) { configuration.icon; configuration.title }
    }
}

/// One server as RawlineMobile draws it: the flag (or a globe), the bold name without its flag, the protocol, the ping
/// in its colour, a pin, and the chevron to the editor; the chosen one is tinted.
struct ServerRow: View {
    @Environment(\.palette) private var palette
    let profile: StoredProfile
    let selected: Bool
    let latency: Int?
    let exitInfo: String?
    let pinned: Bool
    let testing: Bool
    var testRun = 0
    let edit: () -> Void

    var body: some View {
        let split = CountryFlags.split(profile.name)
        HStack(spacing: 0) {
            badge(split.flag).frame(width: 30, height: 30).padding(.leading, 12)
            VStack(alignment: .leading, spacing: 2) {
                Text(split.rest).font(.geologica(17, .bold)).lineLimit(1)
                Text(subtitle).font(.geologica(13)).foregroundStyle(palette.muted).lineLimit(1)
            }
            .padding(.leading, 12).padding(.vertical, 10)
            Spacer(minLength: 6)
            if pinned { Image(systemName: "pin.fill").font(.system(size: 12)).foregroundStyle(palette.muted) }
            latencyView.frame(minWidth: 44)
            if !profile.isGroup {
                Button(action: edit) {
                    Image(systemName: "chevron.right").font(.system(size: 18)).foregroundStyle(palette.text.opacity(0.8))
                        .frame(width: 40, height: 44)
                }
                .buttonStyle(.plain)
            } else {
                Spacer().frame(width: 14)
            }
        }
        .frame(minHeight: 58)
        .glass(MobilePalette.row + 10, tint: selected ? palette.accent : nil)
        .contentShape(Rectangle())
    }

    private var subtitle: String {
        if let exitInfo, !exitInfo.isEmpty { return exitInfo }
        if !profile.supported, let note = profile.note { return note }
        return ProtocolLabel.of(profile)
    }

    @ViewBuilder private var latencyView: some View {
        // While pinged the spinner shows even over an old result; the new one fades in (RawlineMobile, 120 ms).
        if testing {
            // A new test (the button pressed again) starts a fresh spinner: its turn begins over.
            MobileSpinner(size: 20).id(testRun).transition(.opacity)
        } else if let latency {
            Group {
                if latency > 0 {
                    Text("\(latency) ms").font(.geologica(13)).foregroundStyle(Self.color(latency))
                } else {
                    Text("недоступен").font(.geologica(12)).foregroundStyle(palette.muted)
                }
            }
            .transition(.opacity)
        }
    }

    static func color(_ ms: Int) -> Color {
        if ms <= 100 { return Color(red: 0x43 / 255, green: 0xA0 / 255, blue: 0x47 / 255) }
        if ms <= 300 { return Color(red: 0xF9 / 255, green: 0xA8 / 255, blue: 0x25 / 255) }
        return Color(red: 0xE5 / 255, green: 0x39 / 255, blue: 0x35 / 255)
    }

    private func badge(_ flag: String?) -> some View { FlagBadge(flag: flag) }

    /// RawlineMobile's displayProtocol names.
    static func protocolName(_ type: String) -> String {
        let names = ["vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "ss": "Shadowsocks",
                     "socks": "Socks", "http": "HTTP", "hysteria": "Hysteria", "hysteria2": "Hysteria 2", "tuic": "TUIC",
                     "wireguard": "WireGuard", "awg": "AmneziaWG", "anytls": "AnyTLS", "ssh": "SSH", "shadowtls": "ShadowTLS",
                     "naive": "Naive", "mieru": "Mieru", "snell": "Snell", "juicity": "Juicity", "trusttunnel": "TrustTunnel",
                     "openvpn": "OpenVPN", "openconnect": "OpenConnect", "masque": "MASQUE", "warp": "WARP", "qwdtt": "qWDTT",
                     "wdttplus": "WDTT Plus", "mrtt": "MRTT", "csqtt": "CSQTT", "freeturn": "FreeTurn", "olcrtc": "olcRTC",
                     "sstp": "SSTP", "openflux": "OpenFlux", "dnstt": "DNSTT", "masterdns": "MasterDNS", "slipstream": "SlipStream",
                     "aivpn": "AIVPN", "chain": "Chain Proxy", "urltest": "Auto Selector", "fullconfig": "Конфиг sing-box"]
        return names[type] ?? type.uppercased()
    }
}

/// RawlineMobile's MobileSwipeTile: a row that slides to show round glass actions on either side; one open at a time,
/// closing by itself after three seconds.
/// A swipe button: an action, or (share) a set of labelled choices that take the leading buttons' place,
/// as RawlineMobile's MobileSwipeTile.showShareChoices.
/// When a row was last swiped sideways: a tap that ends a swipe opens and picks nothing.
enum SwipeGesture {
    private static var last = Date.distantPast
    static func moved() { last = Date() }
    static var justSwiped: Bool { Date().timeIntervalSince(last) < 0.35 }
}

struct SwipeAction: Identifiable {
    let id = UUID()
    let symbol: String
    let color: Color
    var label: String?
    var choices: (() -> [SwipeAction])?
    var run: () -> Void = {}

    init(symbol: String, color: Color, run: @escaping () -> Void) {
        self.symbol = symbol; self.color = color; self.run = run
    }

    /// A button whose press shows choices; a static function, so a trailing closure always means `run`.
    static func sharing(symbol: String, color: Color, choices: @escaping () -> [SwipeAction]) -> SwipeAction {
        var action = SwipeAction(symbol: symbol, color: color, run: {})
        action.choices = choices
        return action
    }

    /// One way to share: an icon over a short label on the purple of the Android choices.
    static func choice(_ label: String, _ symbol: String, run: @escaping () -> Void) -> SwipeAction {
        var action = SwipeAction(symbol: symbol, color: Color(red: 105 / 255, green: 93 / 255, blue: 176 / 255), run: run)
        action.label = label
        return action
    }
}

struct SwipeRow<Content: View>: View {
    typealias Action = SwipeAction

    @Environment(\.palette) private var palette
    let id: UUID
    @Binding var open: UUID?
    let leading: [Action]
    let trailing: [Action]
    @ViewBuilder let content: () -> Content
    @State private var offset: CGFloat = 0
    @State private var choices: [Action]?
    @State private var drag: CGFloat = 0
    /// Decided at the drag's first move: sideways swipes the row, anything else is the list's scroll.
    @State private var sideways: Bool?

    private let button: CGFloat = 62
    /// RawlineMobile's settle: 280 ms on PathInterpolator(.2, 0, .15, 1).
    private let settle = Animation.timingCurve(0.2, 0, 0.15, 1, duration: 0.28)

    private var shownLeading: [Action] { choices ?? leading }
    private func width(_ actions: [Action]) -> CGFloat { CGFloat(actions.count) * (button + 6) }
    private var leftWidth: CGFloat { width(shownLeading) }
    private var rightWidth: CGFloat { width(trailing) }

    /// The row's position: within the action buttons' width, with a short rubber band past it.
    private var x: CGFloat {
        let raw = offset + drag
        if raw > leftWidth { return leftWidth + (raw - leftWidth) * 0.2 }
        if raw < -rightWidth { return -rightWidth + (raw + rightWidth) * 0.2 }
        return raw
    }

    var body: some View {
        ZStack {
            // Each side's buttons show only in the strip the row uncovers: the row's glass is translucent.
            if !shownLeading.isEmpty {
                HStack(spacing: 6) { ForEach(shownLeading) { action in actionButton(action) } }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .opacity(x > 0 ? min(1, x / leftWidth) : 0)
                    .mask(alignment: .leading) { Rectangle().frame(width: max(0, x)) }
            }
            if !trailing.isEmpty {
                HStack(spacing: 6) { ForEach(trailing) { action in actionButton(action) } }
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .opacity(x < 0 ? min(1, -x / rightWidth) : 0)
                    .mask(alignment: .trailing) { Rectangle().frame(width: max(0, -x)) }
            }
            content()
                // While the buttons show, a tap on the row only closes them (RawlineMobile), it does not pick the server.
                .overlay {
                    if offset != 0 {
                        Color.clear.contentShape(Rectangle())
                            .onTapGesture { withAnimation(settle) { close() }; if open == id { open = nil } }
                    }
                }
                .offset(x: x)
                // Simultaneous, so the list under the row always keeps its vertical scroll.
                .simultaneousGesture(DragGesture(minimumDistance: 12)
                    .onChanged { value in
                        if sideways == nil {
                            sideways = abs(value.translation.width) > abs(value.translation.height) * 1.3
                        }
                        guard sideways == true else { return }
                        SwipeGesture.moved()
                        var t = value.translation.width
                        if shownLeading.isEmpty, offset + t > 0 { t = -offset }
                        if trailing.isEmpty, offset + t < 0 { t = -offset }
                        drag = t
                    }
                    .onEnded { _ in
                        let wasSideways = sideways == true
                        sideways = nil
                        guard wasSideways else { return }
                        let total = offset + drag
                        withAnimation(settle) {
                            drag = 0
                            if total > leftWidth * 0.35, !shownLeading.isEmpty { offset = leftWidth; open = id }
                            else if total < -rightWidth * 0.4, !trailing.isEmpty { offset = -rightWidth; open = id }
                            else { close() }
                        }
                    })
        }
        .onChange(of: open) { now in if now != id, offset != 0 { withAnimation(settle) { close() } } }
        // The buttons close by themselves after 3 s, the share choices wait for a pick (as on Android).
        .task(id: offset) {
            guard offset != 0, choices == nil else { return }
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled, choices == nil else { return }
            withAnimation(settle) { close() }
        }
    }

    private func close() {
        offset = 0
        drag = 0
        choices = nil
    }

    @ViewBuilder private func actionButton(_ action: Action) -> some View {
        Button {
            if let next = action.choices {
                let list = next()
                withAnimation(settle) { choices = list; offset = width(list) }
            } else {
                withAnimation(settle) { close() }
                action.run()
            }
        } label: {
            if let label = action.label {
                VStack(spacing: 4) {
                    MobileIcon(action.symbol, size: 19)
                    Text(label).font(.geologica(10)).lineLimit(1).minimumScaleFactor(0.7)
                }
                .foregroundStyle(palette.text)
                .frame(width: button, height: 52).glass(26, tint: action.color)
            } else {
                MobileIcon(action.symbol, size: 22).foregroundStyle(action.color)
                    .frame(width: button, height: 52).glass(26, tint: action.color)
            }
        }
        .buttonStyle(PressScale())
        .accessibilityLabel(action.label ?? "")
    }
}

/// The import, editor and test sheets the home screen opens (moved from the old server list).
struct ImportSheets: ViewModifier {
    @EnvironmentObject private var store: ProfileStore
    @Binding var showingImport: Bool
    @Binding var importText: String
    @Binding var editing: EditorTarget?
    @Binding var testingServer: StoredProfile?
    @Binding var checkingHashes: StoredProfile?
    @Binding var sharingQR: StoredProfile?
    @Binding var choosingWarp: Bool
    @Binding var buildingGroup: Bool
    @Binding var scanning: Bool
    @Binding var qrPhoto: PhotosPickerItem?
    @Binding var pickingQRPhoto: Bool
    @Binding var importingFile: Bool
    @Binding var sharing: ShareTarget?

    func body(content: Content) -> some View {
        content
            .confirmationDialog("Новое устройство WARP", isPresented: $choosingWarp, titleVisibility: .visible) {
                Button("WireGuard") { Task { await store.addWarp(mode: "wireguard") } }
                Button("AmneziaWG") { Task { await store.addWarp(mode: "amnezia") } }
                Button("MASQUE (HTTP/3)") { Task { await store.addWarp(mode: "masque") } }
                Button("Отмена", role: .cancel) {}
            } message: {
                Text("Регистрирует бесплатное устройство в Cloudflare WARP и добавляет его как сервер. Чтобы пустить трафик через WARP после другого сервера, соберите цепочку «сервер → WARP».")
            }
            .sheet(isPresented: $buildingGroup) { GroupBuilderView().mobileThemed() }
            .shareSheet($sharing)
            .photosPicker(isPresented: $pickingQRPhoto, selection: $qrPhoto, matching: .images)
            .onChange(of: qrPhoto) { item in
                guard let item else { return }
                qrPhoto = nil
                Task {
                    let data = try? await item.loadTransferable(type: Data.self)
                    let codes = data.map(QRCodes.read) ?? []
                    if codes.isEmpty { store.message = String(localized: "На фото не найден QR-код") } else { await store.importText(codes.joined(separator: "\n")) }
                }
            }
            .sheet(isPresented: $scanning) { QRScannerView { code in Task { await store.importText(code) } } }
            .fileImporter(isPresented: $importingFile, allowedContentTypes: [.data, .text, .json, .yaml], allowsMultipleSelection: false) { result in
                guard case .success(let urls) = result, let url = urls.first else { return }
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if store.restoreIfBackup(url) { return }
                if let data = try? Data(contentsOf: url), data.count < 4 << 20 {
                    let text = String(decoding: data, as: UTF8.self)
                    Task { await store.importText(text) }
                } else {
                    store.message = "Не удалось прочитать файл"
                }
            }
            .sheet(item: $checkingHashes) { HashCheckView(profile: $0).mobileThemed() }
            .sheet(item: $sharingQR) { ServerQRView(profile: $0).mobileThemed() }
            .sheet(item: $testingServer) { profile in ServerTestsView(profile: profile).environmentObject(store).mobileThemed() }
            .sheet(item: $editing) { target in ProfileEditorView(original: target.profile).environmentObject(store).mobileThemed() }
            .alert("Ссылка или подписка", isPresented: $showingImport) {
                TextField("vless://… или https://…", text: $importText)
                Button("Добавить") {
                    let text = importText
                    importText = ""
                    Task { await store.importText(text) }
                }
                Button("Отмена", role: .cancel) {}
            }
    }
}

/// A server's flag as a round picture (flag-icons), the emoji when there is no picture, else a globe.
struct FlagBadge: View {
    @Environment(\.palette) private var palette
    let flag: String?

    var body: some View {
        GeometryReader { box in
            let side = min(box.size.width, box.size.height)
            Group {
                if let flag, let code = CountryFlags.code(flag), let image = CountryFlags.image(code) {
                    Image(uiImage: image).resizable().scaledToFill().clipShape(Circle())
                } else if let flag {
                    Text(flag).font(.system(size: side * 0.75))
                } else {
                    Image(systemName: "globe").font(.system(size: side * 0.75, weight: .light)).foregroundStyle(palette.muted)
                }
            }
            .frame(width: side, height: side)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

/// A link to show as a QR code (a subscription's address).
struct QRLink: Identifiable {
    let id = UUID()
    let title: String
    let link: String
}

/// RawlineMobile's shareGroup and the subscription swipe's actions, shared by the group sheet and the
/// subscriptions screen.
@MainActor
enum SubscriptionSwipe {
    static let shareColor = Color(red: 60 / 255, green: 132 / 255, blue: 190 / 255)
    static let deleteColor = Color(red: 220 / 255, green: 66 / 255, blue: 61 / 255)

    static func share(_ sub: Subscription, store: ProfileStore, qr: @escaping (QRLink) -> Void) -> [SwipeAction] {
        func copy(_ value: String) {
            UIPasteboard.general.string = value
            store.message = String(localized: "Скопировано в буфер обмена")
        }
        let members = { store.db.profiles.filter { $0.group == sub.id.uuidString } }
        var list: [SwipeAction] = []
        if !sub.url.isEmpty {
            list.append(.choice("URL", "link") { copy(sub.url) })
            list.append(.choice(String(localized: "QR-код"), "qrcode") { qr(QRLink(title: sub.name, link: sub.url)) })
        }
        list.append(.choice(String(localized: "Профили"), "doc.on.doc") { copy(members().compactMap(\.link).joined(separator: "\n")) })
        list.append(.choice("JSON", "curlybraces") { copy("[" + members().map(\.json).joined(separator: ",") + "]") })
        return list
    }

    static func leading(_ sub: Subscription, store: ProfileStore, qr: @escaping (QRLink) -> Void) -> [SwipeAction] {
        [SwipeAction.sharing(symbol: "doc.on.doc", color: shareColor, choices: { share(sub, store: store, qr: qr) })]
    }

    static func trailing(_ sub: Subscription, store: ProfileStore, removed: @escaping () -> Void = {}) -> [SwipeAction] {
        [SwipeAction(symbol: "trash", color: deleteColor) {
            store.removeSubscription(sub)
            removed()
        }]
    }
}

/// The one store the reorder drops save to.
@MainActor
enum ProfileStoreSaver {
    static weak var store: ProfileStore?
    static func save() { store?.saveOrder() }
}

/// RawlineMobile's MobileReorder on SwiftUI drag and drop: hold a row and move it; the rows give way as it
/// passes over them, and only between rows that may trade places (pinned with pinned).
struct ReorderDrop: DropDelegate {
    let target: UUID
    @Binding var dragging: UUID?
    var compatible: (UUID, UUID) -> Bool = { _, _ in true }
    let move: (UUID, UUID) -> Void

    func dropEntered(info: DropInfo) {
        ReorderActivity.shared.seen()
        guard let dragged = dragging, dragged != target, compatible(dragged, target) else { return }
        withAnimation(.easeInOut(duration: 0.2)) { move(dragged, target) }
    }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        ReorderActivity.shared.seen()
        return DropProposal(operation: .move)
    }

    func performDrop(info: DropInfo) -> Bool {
        ReorderActivity.shared.ended()
        dragging = nil
        saved()
        return true
    }

    var saved: () -> Void = {}
}

/// The lifted row is drawn outside the window's hierarchy and does not inherit its scheme: it takes the
/// window's own (the theme's, WindowScheme), so a light theme lifts a light row.
enum DragPreviewScheme {
    static var current: ColorScheme {
        let window = UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first
        return window?.traitCollection.userInterfaceStyle == .light ? .light : .dark
    }
}

/// Whether a reorder drag is really going on: the rows' drop delegates report it while the lifted row moves
/// over the list. SwiftUI asks for the drag's item as soon as a hold starts, also when the hold then turns
/// into a swipe or a scroll and no drag follows; then nothing reports an end, and a row hidden on the ask
/// alone stayed blank ("the profile vanished after a swipe"). A row hides only while this is on; it goes
/// off by itself after a quiet moment. Drop delegates and the drag's end both run on the main thread.
final class ReorderActivity: ObservableObject {
    static let shared = ReorderActivity()
    @Published private(set) var active = false
    private var quiet: DispatchWorkItem?

    func seen() {
        if !active { active = true }
        quiet?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.active = false }
        quiet = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 2, execute: work)
    }

    func ended() {
        quiet?.cancel()
        quiet = nil
        if active { active = false }
    }
}

/// Hides the held row only while its drag is really on (ReorderActivity).
private struct ReorderHiding: ViewModifier {
    let id: UUID
    @Binding var dragging: UUID?
    @ObservedObject private var activity = ReorderActivity.shared

    func body(content: Content) -> some View {
        content
            .opacity(dragging == id && activity.active ? 0 : 1)
            .onChange(of: activity.active) { active in
                // The row is back: its order so far is saved. The drag itself stays known, so a drop that still
                // comes (a lifted row held still) moves it as usual.
                if !active, dragging == id { ProfileStoreSaver.save() }
            }
    }
}

/// Released by the system when its drag session ends, dropped or not: the only end a cancelled drag reports.
final class DragEndProvider: NSItemProvider {
    var onEnd: (() -> Void)?
    deinit {
        let end = onEnd
        DispatchQueue.main.async { end?() }
    }
}

extension View {
    /// A row that can be held and dragged to a new place in its list.
    func reorderable(_ id: UUID, dragging: Binding<UUID?>, compatible: @escaping (UUID, UUID) -> Bool = { _, _ in true },
                     move: @escaping (UUID, UUID) -> Void) -> some View {
        // As RawlineMobile's ItemTouchHelper: the row itself goes with the finger. The system lifts a copy, so
        // the copy is the row at its own size and the row in the list is left blank while it is held: no
        // second, shrunken row beside the first.
        onDrag({
            // A drag that ended outside the list left its order unsaved: it is saved when the next one starts.
            if dragging.wrappedValue != nil { ProfileStoreSaver.save() }
            dragging.wrappedValue = id
            let provider = DragEndProvider(object: id.uuidString as NSString)
            // Dropped outside any row (no performDrop): the row shows again when the system lets go.
            provider.onEnd = {
                ReorderActivity.shared.ended()
                if dragging.wrappedValue == id {
                    dragging.wrappedValue = nil
                    ProfileStoreSaver.save()
                }
            }
            return provider
        }, preview: { self.environment(\.colorScheme, DragPreviewScheme.current) })
        .modifier(ReorderHiding(id: id, dragging: dragging))
        .onDrop(of: [.text], delegate: ReorderDrop(target: id, dragging: dragging, compatible: compatible, move: move,
                                                   saved: ProfileStoreSaver.save))
    }
}

extension View {
    /// A scroll view that springs even when its content is shorter than it (iOS 16.4+ says so outright).
    /// Scrolls (and bounces) only when the content is longer than the view.
    @ViewBuilder func bouncesWhenLonger() -> some View {
        if #available(iOS 16.4, *) { scrollBounceBehavior(.basedOnSize) } else { self }
    }
}

/// The profile list's protocol line, as RawlineMobile's Outbound.displayProtocol: "VLESS / XHTTP / Reality",
/// "Trojan / TCP / TLS"; protocols without a stream show their name alone ("Hysteria 2", "MRTT (VK)").
enum ProtocolLabel {
    static func of(_ profile: StoredProfile) -> String {
        guard let root = ProfileFormFields.object(profile.json) else { return ServerRow.protocolName(profile.type) }
        let out = root["outbound"] as? [String: Any] ?? [:]
        let xray = root["xray"] as? [String: Any]
        let carrier = root["carrier"] as? [String: Any] ?? [:]
        let type = profile.type
        let name = displayType(type, out: out, xray: xray, carrier: carrier)
        if let xray {
            let stream = xray["streamSettings"] as? [String: Any] ?? [:]
            guard ["vless", "vmess", "trojan"].contains(xray["protocol"] as? String ?? type) else { return name }
            let network = stream["network"] as? String ?? ""
            let transport = transportName(network == "xdns" ? "XDNS" : network)
            var parts = [name, transport.isEmpty ? "TCP" : transport]
            switch stream["security"] as? String {
            case "reality": parts.append("Reality")
            case "tls": parts.append("TLS")
            default: break
            }
            return parts.joined(separator: " / ")
        }
        guard ["vless", "vmess", "trojan"].contains(out["type"] as? String ?? type) else { return name }
        let transport = transportName((out["transport"] as? [String: Any])?["type"] as? String ?? "")
        var parts = [name, transport.isEmpty ? "TCP" : transport]
        if let tls = out["tls"] as? [String: Any], tls["enabled"] as? Bool == true {
            if (tls["reality"] as? [String: Any])?["enabled"] as? Bool == true { parts.append("Reality") }
            else if tls["certificate_sha256"] != nil || tls["certificate_public_key_sha256"] != nil { parts.append("TLS") }
            else if tls["insecure"] as? Bool == true { parts.append("Insecure TLS") }
            else { parts.append("TLS") }
        }
        return parts.joined(separator: " / ")
    }

    static func transportName(_ type: String) -> String {
        switch type {
        case "", "tcp", "raw": return ""
        case "ws": return "WebSocket"
        case "grpc": return "gRPC"
        case "http", "h2": return "HTTP"
        case "httpupgrade": return "HTTPUpgrade"
        case "xhttp", "splithttp": return "XHTTP"
        case "quic": return "QUIC"
        case "kcp", "mkcp": return "mKCP"
        default: return type.uppercased()
        }
    }

    /// RawlineMobile's displayType of each outbound class.
    static func displayType(_ type: String, out: [String: Any], xray: [String: Any]?, carrier: [String: Any]) -> String {
        func str(_ v: Any?) -> String { (v as? String) ?? "" }
        switch type {
        case "vless": return xray != nil ? "VLESS (Xray)" : "VLESS"
        case "vmess": return "VMess"
        case "hysteria2": return "Hysteria 2"
        case "hysteria": return "Hysteria"
        case "http": return (out["tls"] as? [String: Any])?["enabled"] as? Bool == true ? "HTTPS" : "HTTP"
        case "socks": return str(out["phobos_key"]).isEmpty ? "Socks" : "Phobos"
        case "wireguard": return out["amnezia"] != nil || out["jc"] != nil ? "AWG" : "WireGuard"
        case "awg": return "AWG"
        case "naive": return "Naive"
        case "chain": return "Chain Proxy"
        case "urltest": return "Auto Selector"
        case "qwdtt":
            let wdtt = carrier["wdtt_link"] as? Bool ?? false
            return (wdtt ? "WDTT" : "qWDTT") + (str(carrier["mode"]) == "wg" ? " (WG)" : " (RAW)")
        case "mrtt":
            let provider = str(carrier["provider"])
            return "MRTT (" + (provider == "max" ? "«Мессенджер, который ловит даже на парковке»" : provider == "teams" ? "«Первый мессенджер Пашки» Teams" : "«Первый мессенджер Пашки»") + ")"
        case "freeturn": return "FreeTurn (" + (str(carrier["provider"]) == "direct" ? "Direct" : "«Первый мессенджер Пашки»") + ")"
        case "csqtt":
            let version = str(carrier["version"])
            let turn = str(carrier["turn_transport"]).uppercased()
            let head = version == "2.1.9" ? "CSQTT 2.1.9" : version == "2.5.3" ? "CSQTTR 2.5.3" : "CSQTT"
            return turn.isEmpty ? head : head + " (" + turn + ")"
        case "openfluxkey": return "OpenFlux Key"
        case "s3bypass": return "S3 Bypass"
        case "ipsec": return "IKEv2"
        case "l2tp": return "L2TP/IPsec"
        default: return ServerRow.protocolName(type)
        }
    }
}
