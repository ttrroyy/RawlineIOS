import PhotosUI
import RawlineCore
import SwiftUI
import UniformTypeIdentifiers

/// The servers of the group on the screen, made once for each change of them: the screen is drawn anew with every ping,
/// message and refresh, and went through the whole of a large subscription several times for each.
@MainActor
final class HomeServers {
    private struct Key: Equatable { let version: Int, group: String, pinned: String, pings: Int }
    private var key: Key?
    private(set) var list: [StoredProfile] = []
    private(set) var ids: [UUID] = []
    private(set) var pins: Set<UUID> = []

    func of(_ store: ProfileStore, group: String, pinned: String, byPing: Bool) -> HomeServers {
        let now = Key(version: store.dbVersion, group: group, pinned: pinned, pings: byPing ? store.latencyVersion : -1)
        guard now != key else { return self }
        key = now
        pins = Set(pinned.split(separator: ",").compactMap { UUID(uuidString: String($0)) })
        let list = ServerOrder.shown(store.db.profiles, group: group, pins: pins, latency: byPing ? store.latency : nil)
        self.list = list
        ids = list.map(\.id)
        return self
    }
}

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

    // Held, not watched: only the views that show them redraw with their figures (MobileHomeLive.swift).
    @State private var stats = StatsModel()
    @State private var live = HomeLive()
    @State private var servers = HomeServers()
    @State private var serverOrder = ReorderList()
    @State private var groupOrder = ReorderList()
    @State private var routeOrder = ReorderList()
    @ObservedObject private var routes = RouteProfileStore.shared
    @ObservedObject private var routeImports = RouteImports.shared
    @ObservedObject private var layout = MobileHomeLayout.shared
    @State private var path = NavigationPath()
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
    @State private var choosingTurn: StoredProfile?
    @State private var sharingQR: StoredProfile?
    @State private var choosingWarp = false
    @State private var choosingBypass = false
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
    /// The server whose menu is open (its row held and let go).
    @State private var menuProfile: StoredProfile?
    @State private var selectedIDs: Set<UUID> = []
    /// What to do once the sheet on the screen has gone: a second one asked for at the same moment never opened.
    @State private var afterSheet: (() -> Void)?
    @State private var groupQR: QRLink?
    @State private var openSwipe: UUID?
    @State private var confirmDelete: StoredProfile?
    @State private var tool: HomeTool?

    enum Route: Hashable { case settings, routing, subscriptions, stats, connections, logs, autoSelect, subscription(UUID) }

    private var subscription: Subscription? { store.db.subscriptions.first { $0.id.uuidString == groupID } }
    private var groupTitle: String { subscription?.name ?? String(localized: "Список серверов") }
    private var pinned: Set<String> { Set(pinnedRaw.split(separator: ",").map(String.init)) }

    /// The group's servers in the order they are shown.
    private var profiles: [StoredProfile] { shown.list }
    private var shown: HomeServers { servers.of(store, group: groupID, pinned: pinnedRaw, byPing: subscription?.sortRule == 1) }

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
                case .connections: CurrentConnectionsView()
                case .logs: LogView()
                case .autoSelect: AutoSelectView()
                case .subscription(let id):
                    if let sub = store.db.subscriptions.first(where: { $0.id == id }) { SubscriptionView(sub: sub) }
                }
            }
            .task(id: vpn.status) { await poll() }
            .onChange(of: vpn.status) { status in
                // A new connection (or none) has another exit: the last check no longer holds.
                if status != .connected { store.clearCurrentConnection(); StatsModel.forget() }
                if status == .connected, store.settings.stats { stats.start(secret: store.settings.apiSecret, connections: false) } else { stats.stop() }
            }
            .onAppear {
                if vpn.status == .connected, store.settings.stats { stats.start(secret: store.settings.apiSecret, connections: false) }
                if !groupID.isEmpty, subscription == nil { groupID = "" }
                reveal(store.revealed)
            }
            .onChange(of: groupID) { _ in selectedIDs.removeAll() }
            .onChange(of: store.revealed) { reveal($0) }
            .modifier(importSheets)
            .modifier(HomeToolSheet(tool: $tool))
            .sheet(isPresented: $groupMenu, onDismiss: sheetGone) { groupSheet }
            .sheet(isPresented: $routeMenu, onDismiss: sheetGone) { routeSheet }
            .sheet(item: $menuProfile, onDismiss: sheetGone) { profile in
                let targets = targetProfiles(for: profile)
                FittedSheet {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(targets.count > 1 ? String(localized: "Выбрано: \(targets.count)") : profile.name)
                                .font(.geologica(18, .bold)).lineLimit(2)
                                .padding(.horizontal, 6).padding(.top, 22).padding(.bottom, 4)
                            profileMenu(profile)
                        }
                        .buttonStyle(SheetRowStyle())
                        .menuStyle(.button)
                        .padding(.horizontal, 14).padding(.bottom, 16)
                    }
                    .frame(maxHeight: UIScreen.main.bounds.height * 0.72)
                }
                .mobileThemed()
            }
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
        }
        // On the whole stack, not on this screen in it: they come up on the screens opened from here as well.
        .sheet(item: $routeImports.offer) { RouteOfferView(offer: $0).mobileThemed() }
        .sheet(item: $store.offeredSet) { ServerSetView(set: $0).environmentObject(store).mobileThemed() }
        .modifier(ServerVersionDialog())
        .overlay(alignment: .bottom) { toast }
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
                .contentShape(Rectangle())
                .onTapGesture { if !selectedIDs.isEmpty { selectedIDs.removeAll() } }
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
    @ViewBuilder private var controlPart: some View {
        if layout.switchControl {
            VStack(spacing: 4) {
                Button(action: toggle) {
                    HStack(spacing: 12) {
                        if let p = store.selected {
                            FlagBadge(flag: CountryFlags.split(p.name).flag).frame(width: 26, height: 26)
                        } else {
                            Image(systemName: "power").font(.system(size: 18, weight: .semibold)).foregroundStyle(palette.accent).frame(width: 26, height: 26)
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            Text(store.selected?.name ?? String(localized: "Сервер не выбран"))
                                .font(.geologica(16, .bold)).foregroundStyle(palette.text).lineLimit(1)
                            Text(vpn.status == .connected ? String(localized: "Подключено")
                                 : (vpn.status == .connecting || vpn.launching) ? String(localized: "Подключение…")
                                 : String(localized: "Нажмите, чтобы подключиться"))
                                .font(.geologica(12)).foregroundStyle(vpn.status == .connected ? palette.accent : palette.muted).lineLimit(1)
                        }
                        Spacer(minLength: 8)
                        let active = vpn.status == .connected || vpn.status == .connecting || vpn.launching
                        Capsule().fill(active ? palette.accent : palette.muted.opacity(0.28)).frame(width: 52, height: 32)
                            .overlay(alignment: active ? .trailing : .leading) {
                                Circle().fill(Color.white).frame(width: 26, height: 26).padding(3)
                            }
                            .animation(.easeInOut(duration: 0.18), value: active)
                    }
                    .padding(.horizontal, 16).padding(.vertical, 12)
                    .glass(MobilePalette.row, tint: vpn.status == .connected ? palette.accent : nil)
                }
                .buttonStyle(PressScale())
                .padding(.top, 8)
                connectionLine
            }
        } else {
            VStack(spacing: 0) { orb; connectionLine }
        }
    }

    private var diagnostics: some View { HomeDiagnostics(live: live) }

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
        Button { choosingWarp = true } label: { Label("Cloudflare WARP", systemImage: "cloud") }
        Button { choosingBypass = true } label: { Label("Обход DPI", systemImage: "shuffle") }
        Button { buildingGroup = true } label: { Label("Цепочка или автовыбор", systemImage: "point.3.connected.trianglepath.dotted") }
            .disabled(store.db.profiles.isEmpty)
        Button {
            UIPasteboard.general.string = "[" + store.db.profiles.map(\.json).joined(separator: ",") + "]"
            store.message = String(localized: "JSON всех серверов скопирован")
        } label: { Label("Копировать JSON всех", systemImage: "curlybraces") }
    }

    private var groupSheet: some View {
        groupOrder.ids = store.db.subscriptions.map(\.id)
        groupOrder.move = { store.moveSubscription($0, to: $1) }
        groupOrder.spacing = 10
        return FittedSheet {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Группы").font(.geologica(22, .bold)).padding(.horizontal, 6).padding(.top, 28).padding(.bottom, 6)
                    if !store.db.isDefaultGroupHidden || store.db.subscriptions.isEmpty || store.count("") > 0 {
                        if !store.db.subscriptions.isEmpty {
                            SwipeRow(id: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!, open: $openGroupSwipe,
                                     leading: [],
                                     trailing: [SwipeAction(symbol: "trash", color: SubscriptionSwipe.deleteColor) {
                                         store.removeDefaultGroup()
                                         if groupID == "" { groupID = store.db.subscriptions.first?.id.uuidString ?? "" }
                                     }]) {
                                groupChoice(id: "", title: String(localized: "Список серверов"), count: store.count(""))
                            }
                        } else {
                            groupChoice(id: "", title: String(localized: "Список серверов"), count: store.count(""))
                        }
                    }
                    ForEach(store.db.subscriptions) { sub in
                        // Swiped right: the ways to share it; left: delete (RawlineMobile's group picker).
                        SwipeRow(id: sub.id, open: $openGroupSwipe,
                                 leading: SubscriptionSwipe.leading(sub, store: store) { groupQR = $0 },
                                 trailing: SubscriptionSwipe.trailing(sub, store: store) { if groupID == sub.id.uuidString { groupID = "" } }) {
                            groupChoice(id: sub.id.uuidString, title: sub.name, count: store.count(sub.id.uuidString))
                        }
                        .reorderable(sub.id, in: groupOrder)
                    }
                    HStack(spacing: 12) {
                        Button { leave { showingImport = true } } label: {
                            Text("Добавить подписку").font(.geologica(15, .bold)).frame(maxWidth: .infinity).frame(height: 52).glass()
                        }
                        Button { leave { go(.subscriptions) } } label: {
                            Text("Управление").font(.geologica(15, .bold)).frame(maxWidth: .infinity).frame(height: 52).glass()
                        }
                    }
                    .buttonStyle(PressScale())
                    .foregroundStyle(palette.text)
                    .padding(.top, 6)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 16)
        }
        .sheet(item: $groupQR) { ServerQRView(title: $0.title, link: $0.link).mobileThemed() }
    }

    private func groupChoice(id: String, title: String, count: Int) -> some View {
        Button { if !SwipeGesture.justSwiped { groupID = id; groupMenu = false } } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.geologica(17, .bold))
                    Text("Серверов: \(count)").font(.geologica(13)).foregroundStyle(palette.muted)
                }
                Spacer()
                ChoiceMark(id == groupID)
            }
            .padding(.horizontal, 18).frame(height: 66)
            .glass(MobilePalette.row, tint: id == groupID ? palette.accent : nil)
        }
        .buttonStyle(PressScale())
        .foregroundStyle(palette.text)
    }

    // MARK: orb

    private var connected: Bool { vpn.status == .connected }

    private var orb: some View {
        HomeOrb(live: live, layout: layout, toggle: toggle, openConnections: { go(.connections) }, openAutoSelect: { go(.autoSelect) })
    }

    @ViewBuilder private var connectionLine: some View {
        HStack(alignment: .center) {
            if connected {
                Button { store.checkCurrentConnection() } label: {
                    // RawlineMobile: "Проверить текущее\nподключение", 12, two lines; here the ping, then the exit.
                    Text(store.currentExit ?? String(localized: "Проверить текущее\nподключение"))
                        .font(.geologica(12)).foregroundStyle(palette.muted).multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(minWidth: 120, minHeight: 44, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PressScale())
                Spacer()
                HomeSpeed(stats: stats)
            }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: connected ? 52 : 40)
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
                        Text(error).font(.geologica(12)).foregroundStyle(palette.bad)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.leading, 18)
                .contentShape(Rectangle())
                // RawlineMobile's MobileSubscriptionSwipe: a sideways swipe on the title moves to the next or
                // previous subscription, a long press opens its settings; without the picker on the screen a tap opens
                // it, with it a double tap opens the subscriptions.
                .onTapGesture(count: layout.chipHidden ? 1 : 2) { if SwipeGesture.justSwiped { return }; if layout.chipHidden { groupMenu = true } else { go(.subscriptions) } }
                .rowGestures(swipe: RowSwipe(allows: { _ in true }, changed: { _ in }, ended: { dx, speed in
                    guard abs(dx) >= 30 || abs(speed) > 300 else { return }
                    let ids = [""] + store.db.subscriptions.map(\.id.uuidString)
                    guard let index = ids.firstIndex(of: groupID) else { return }
                    let next = index + (dx < 0 ? 1 : -1)
                    if ids.indices.contains(next) { withAnimation(.easeInOut(duration: 0.2)) { groupID = ids[next] } }
                }), hold: { if let subscription { go(.subscription(subscription.id)) } })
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
                    if routeUsesWarp || warpForAll { WarpMark(size: 14) } else { Image(systemName: "arrow.triangle.branch").font(.system(size: 14)) }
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

    /// A rule of the routing in use sends traffic to a WARP profile.
    private var routeUsesWarp: Bool {
        guard !providerLocked, let rules = routes.current?.rules else { return false }
        let targets = Set(rules.filter { !$0.disabled && $0.action == "proxy" }.compactMap(\.server))
        return !targets.isEmpty && store.db.profiles.contains { targets.contains($0.id) && WarpProfiles.usesWarp($0) }
    }

    /// Everything goes through the WARP chosen in its settings.
    private var warpForAll: Bool {
        store.settings.warpAll && GlobalWarp.profile(store.settings.warpProfile, in: store.db.profiles) != nil
    }

    private var routingText: String {
        if providerLocked { return String(localized: "Маршрутизация: провайдера") }
        return String(localized: "Маршрутизация: \(routes.currentName)")
    }

    /// RawlineMobile's routePicker: what decides the routing of the subscription in use (when it is not the
    /// client's), then the route profiles one line each, the current one lit — tap to switch, hold to move —
    /// and "Добавить профиль" / "Управление профилями".
    private var routeSheet: some View {
        routeOrder.ids = routes.profiles.map(\.id)
        routeOrder.move = { routes.move($0, to: $1) }
        routeOrder.corner = MobilePalette.row
        return FittedSheet {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Маршрутизирующий профиль").font(.geologica(22, .bold)).padding(.horizontal, 6).padding(.top, 28).padding(.bottom, 6)
                    if routeSubscription?.route != nil {
                        Button {
                            if SwipeGesture.justSwiped { return }
                            routeMenu = false
                            useProviderRoute(true)
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Маршрутизация провайдера").font(.geologica(15, .bold))
                                Text("Правила, которые прислала подписка. Чтобы отключить их, выберите другой профиль ниже.")
                                    .font(.geologica(12)).foregroundStyle(palette.muted).multilineTextAlignment(.leading)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16).padding(.vertical, 12)
                            .glass(MobilePalette.row, tint: providerLocked ? palette.accent : nil)
                        }
                        .buttonStyle(PressScale())
                        .foregroundStyle(palette.text)
                        .accessibilityValue(providerLocked ? Text("Текущий маршрутизирующий профиль") : Text(""))
                        .padding(.bottom, 6)
                    }
                    routeChoice(nil, String(localized: "По умолчанию"))
                    ForEach(routes.profiles) { profile in
                        routeChoice(profile.id, profile.name)
                            .reorderable(profile.id, in: routeOrder)
                    }
                    HStack(spacing: 12) {
                        Button { leave { newRoute = RouteProfileModel(name: String(localized: "Новый профиль")) } } label: {
                            Text("Добавить профиль").font(.geologica(14)).frame(maxWidth: .infinity).frame(minHeight: 52).glass()
                        }
                        Button { leave { go(.routing) } } label: {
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
        // The home screen's own message shows under this sheet.
        .overlay(alignment: .bottom) { toast }
    }

    /// One line, bold, the current one lit. While the provider's routing decides none is; a tap takes over from it.
    private func routeChoice(_ id: UUID?, _ name: String) -> some View {
        let current = !providerLocked && routes.currentID == id
        return Button {
            if SwipeGesture.justSwiped { return }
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
        .accessibilityValue(current ? Text("Текущий маршрутизирующий профиль") : Text(""))
    }

    /// RouteQuickSwitch.switchTo: the profile becomes current and a running tunnel reloads with it at once.
    private func switchRoute(_ id: UUID?) {
        let wasProvider = providerLocked
        guard wasProvider || routes.currentID != id else { return }
        routes.currentID = id
        if wasProvider { setProviderRoute(false) }
        store.message = String(localized: "Маршрутизирующий профиль: \(routes.currentName)")
        reloadRoute()
    }

    /// The routing of the selected server's subscription decides again.
    private func useProviderRoute(_ on: Bool) {
        guard on != providerLocked else { return }
        setProviderRoute(on)
        store.message = routingText
        reloadRoute()
    }

    private func setProviderRoute(_ on: Bool) {
        guard var sub = routeSubscription else { return }
        sub.useRoute = on
        store.updateSubscription(sub)
    }

    private func reloadRoute() {
        vpn.reload(store)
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
        if store.testing {
            Button(role: .destructive) { store.stopTests() } label: { Label("Остановить тестирование", systemImage: "stop.circle") }
            Divider()
        }
        if let subscription {
            Button { Task { await store.update(subscription) } } label: { Label("Обновить подписку", systemImage: "arrow.triangle.2.circlepath") }
        }
        Button { store.test(profiles) } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.33percent") }
        Button { for p in profiles where p.supported { store.ipTest(p) } } label: { Label("Тест выходного IP", systemImage: "globe") }.disabled(profiles.isEmpty)
        Button { tool = .compound(profiles) } label: { Label("Комплексный тест", systemImage: "square.3.layers.3d") }.disabled(profiles.isEmpty)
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
        let shown = shown, list = shown.list, pins = shown.pins
        let chosen = store.selected?.id, chosenWarp = routeUsesWarp || warpForAll
        // A list kept by ping has no order of its own to change: its rows are held for the menu only.
        serverOrder.ids = subscription?.sortRule == 1 ? [] : shown.ids
        serverOrder.compatible = { pins.contains($0) == pins.contains($1) }
        serverOrder.move = { store.moveProfile($0, to: $1) }
        serverOrder.corner = MobilePalette.row + 10
        // Only the rows near the screen are built: a subscription may have hundreds.
        return LazyVStack(spacing: 6) {
            if list.isEmpty {
                Text(subscription == nil ? "Добавьте сервер кнопкой «+»" : "В подписке нет серверов")
                    .font(.geologica(15)).foregroundStyle(palette.muted).padding(.top, 28)
            }
            ForEach(list) { profile in
                let pin = pins.contains(profile.id)
                // RawlineMobile's server swipe: (automatic selection's state,) tests, IP and services, share; pin and delete.
                SwipeRow(id: profile.id, open: $openSwipe, leading: [
                    SwipeAction(symbol: "rl.test", color: Color(red: 36 / 255, green: 171 / 255, blue: 85 / 255)) { store.test(profile) },
                    SwipeAction.sharing(symbol: "arrowshape.turn.up.right", color: Color(red: 60 / 255, green: 132 / 255, blue: 190 / 255), choices: { shareChoices(profile) }),
                ], trailing: [
                    SwipeAction(symbol: pin ? "pin.slash" : "pin", color: Color(red: 201 / 255, green: 140 / 255, blue: 40 / 255)) {
                        // Once the row has closed: it then moves to its new place whole, its mark with it.
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { withAnimation(.easeInOut(duration: 0.25)) { togglePin(profile) } }
                    },
                    // Deleted at once, as on Android: the swipe and the button are already two steps.
                    SwipeAction(symbol: "trash", color: Color(red: 220 / 255, green: 66 / 255, blue: 61 / 255)) {
                        if let i = store.db.profiles.firstIndex(of: profile) { store.delete(at: IndexSet(integer: i), in: store.db.profiles) }
                    },
                ]) {
                    ServerRow(profile: profile, selected: profile.id == chosen, latency: store.latency[profile.id],
                              exitInfo: store.exitInfo[profile.id], services: store.serviceMarks(profile.id), pinned: pin, testing: store.pinging.contains(profile.id), testRun: store.testRun,
                              measuring: store.measuring.contains(profile.id),
                              warp: profile.type != "fullconfig" && (WarpProfiles.usesWarp(profile) || (profile.id == chosen && chosenWarp)),
                              multiSelected: selectedIDs.contains(profile.id)) {
                        editing = EditorTarget(profile: profile)
                    }
                    .onTapGesture {
                        if SwipeGesture.justSwiped { return }
                        if !selectedIDs.isEmpty {
                            toggleSelection(profile.id)
                        } else {
                            choose(profile)
                        }
                    }
                    .accessibilityAction(named: Text("Меню")) { menuProfile = profile }
                }
                .reorderable(profile.id, in: serverOrder) { menuProfile = profile }
            }
        }
        // Another group is another list: hundreds of rows are not compared with hundreds of others.
        .id(groupID)
        .padding(.top, 10)
    }

    /// RawlineMobile's shareProfile: the link, its QR code and the JSON, in the swipe's place.
    private func shareChoices(_ profile: StoredProfile) -> [SwipeAction] {
        var list: [SwipeAction] = []
        if let link = profile.shareLink {
            list.append(.choice("URL", "link") { copy(link) })
            list.append(.choice(String(localized: "QR-код"), "qrcode") { sharingQR = profile })
        }
        if canExportConf(profile) {
            list.append(.choice(".conf", "doc.text") { exportConf(profile) })
        }
        list.append(.choice("JSON", "curlybraces") { copy(Self.pretty(profile.json)) })
        return list
    }

    private func canExportConf(_ profile: StoredProfile) -> Bool {
        guard ["wireguard", "amneziawg"].contains(profile.type) else { return false }
        var error: NSError?
        return !RliosExportWGConf(profile.json, &error).isEmpty && error == nil
    }

    private func exportConf(_ profile: StoredProfile) {
        var error: NSError?
        let text = RliosExportWGConf(profile.json, &error)
        guard error == nil, !text.isEmpty else {
            store.message = error?.localizedDescription ?? String(localized: "Не удалось экспортировать .conf")
            return
        }
        let safe = profile.name.replacingOccurrences(of: "[^A-Za-z0-9._-]+", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-."))
        let base = safe.isEmpty ? (profile.type == "amneziawg" ? "amneziawg" : "wireguard") : safe
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-\(base).conf")
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            sharing = ShareTarget(url: url)
        } catch {
            store.message = error.localizedDescription
        }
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

    private func targetProfiles(for profile: StoredProfile) -> [StoredProfile] {
        if selectedIDs.contains(profile.id), selectedIDs.count > 1 {
            return profiles.filter { selectedIDs.contains($0.id) }
        }
        return [profile]
    }

    private func toggleSelection(_ id: UUID) {
        if selectedIDs.contains(id) { selectedIDs.remove(id) } else { selectedIDs.insert(id) }
    }

    @ViewBuilder private func profileMenu(_ profile: StoredProfile) -> some View {
        let targets = targetProfiles(for: profile)
        let targetIDs = Set(targets.map(\.id))
        let multi = targets.count > 1
        let allPinned = targets.allSatisfy { pinned.contains($0.id.uuidString) }
        Button {
            leave {
                withAnimation(.easeInOut(duration: 0.25)) {
                    var set = pinned
                    for t in targets {
                        if allPinned { set.remove(t.id.uuidString) } else { set.insert(t.id.uuidString) }
                    }
                    pinnedRaw = set.sorted().joined(separator: ",")
                }
            }
        } label: { Label(allPinned ? "Открепить" : "Закрепить", systemImage: allPinned ? "pin.slash" : "pin") }
        Divider()
        if !multi {
            let runningThis = vpn.isActive && store.selected?.id == profile.id
            Button {
                leave {
                    if runningThis { vpn.disconnect() }
                    else {
                        store.select(profile)
                        if vpn.isActive { vpn.reload(store) }
                        else { Task { await vpn.connect(profile: profile, settings: store.settings) } }
                    }
                }
            } label: { Label(runningThis ? "Остановить" : "Запустить", systemImage: runningThis ? "stop.fill" : "play.fill") }
            if let asked = profile.withoutVersion, let question = ServerVersionQuestion(asked, settings: nil) {
                Button { leave { vpn.versionQuestion = question } } label: { Label("Версия сервера", systemImage: "questionmark.circle") }
            }
            if let link = profile.shareLink {
                Button { leave { copy(link) } } label: { Label("Копировать ссылку", systemImage: "doc.on.doc") }
                Button { leave { sharingQR = profile } } label: { Label("QR-код", systemImage: "qrcode") }
            }
            if canExportConf(profile) {
                Button { leave { exportConf(profile) } } label: {
                    Label(profile.type == "amneziawg" ? "Экспорт AmneziaWG (.conf)" : "Экспорт WireGuard (.conf)", systemImage: "doc.text")
                }
            }
            Button { leave { editing = EditorTarget(profile: profile) } } label: { Label("Изменить", systemImage: "pencil") }.disabled(profile.type == "chain")
        }
        Button(role: .destructive) {
            leave {
                if multi {
                    selectedIDs.removeAll()
                    _ = store.remove(targetIDs)
                } else {
                    confirmDelete = profile
                }
            }
        } label: { Label("Удалить", systemImage: "trash") }
        Divider()
        Button { leave { selectedIDs = Set(profiles.map(\.id)) } } label: { Label("Выбрать все", systemImage: "checkmark.circle") }
        if !selectedIDs.isEmpty {
            Button { leave { selectedIDs.removeAll() } } label: { Label("Снять выделение", systemImage: "xmark.circle") }
        }
        Button {
            leave {
                store.duplicate(targets)
                selectedIDs.removeAll()
            }
        } label: { Label("Дублировать", systemImage: "plus.square.on.square") }
        if !store.db.subscriptions.isEmpty {
            Menu {
                if targets.contains(where: { $0.group != nil }) {
                    Button("Список серверов") {
                        leave {
                            store.move(targets, to: "")
                            selectedIDs.removeAll()
                        }
                    }
                }
                ForEach(store.db.subscriptions.filter { sub in targets.contains { $0.group != sub.id.uuidString } }) { sub in
                    Button {
                        leave {
                            store.move(targets, to: sub.id.uuidString)
                            selectedIDs.removeAll()
                        }
                    } label: { Text(verbatim: sub.name) }
                }
            } label: { Label(multi ? "Переместить (\(targets.count)) в группу" : "Переместить в группу", systemImage: "folder") }
        }
        Divider()
        if store.testing {
            Button(role: .destructive) { leave { store.stopTests() } } label: { Label("Остановить тестирование", systemImage: "stop.circle") }
            Divider()
        }
        Button { leave { store.test(targets) } } label: { Label("Тест задержки", systemImage: "gauge.with.dots.needle.33percent") }.disabled(targets.allSatisfy { !$0.supported })
        Button { leave { store.speedTest(targets) } } label: { Label("Тест скорости", systemImage: "speedometer") }.disabled(targets.allSatisfy { !$0.supported })
        Button { leave { store.ipTest(targets) } } label: { Label(multi ? "Определить выходной IP выбранных" : "Определить выходной IP", systemImage: "globe") }.disabled(targets.allSatisfy { !$0.supported })
        Button { leave { store.serviceTest(targets) } } label: { Label("Проверка сервисов", systemImage: "checkmark.shield") }.disabled(targets.allSatisfy { !$0.supported })
        Button { leave { tool = .compound(targets.filter(\.supported)) } } label: { Label("Комплексный тест", systemImage: "square.3.layers.3d") }.disabled(targets.allSatisfy { !$0.supported })
        if !multi {
            if WarpProfiles.isWarp(profile) {
                Button { leave { tool = .warp(profile) } } label: { Label("Найти адрес WARP", systemImage: "magnifyingglass") }
            }
            if RliosCanFindResolvers(profile.json) {
                Button { leave { tool = .resolvers(profile) } } label: { Label("Найти резолверы", systemImage: "magnifyingglass") }
            }
            if ["qwdtt", "wdttplus", "csqtt"].contains(profile.type), !RliosProfileHashes(profile.json).isEmpty {
                Button { leave { checkingHashes = profile } } label: { Label("Проверить хеши", systemImage: "checkmark.shield") }
            }
            if TurnChoice.takes(profile) {
                Button { leave { choosingTurn = profile } } label: { Label("Источник TURN", systemImage: "person.crop.circle") }
            }
        }
        Button { leave { store.clearLatency(for: targetIDs) } } label: { Label("Очистить результат теста", systemImage: "eraser") }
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
                .gesture(
                    DragGesture(minimumDistance: 12)
                        .onEnded { value in
                            if value.translation.height > 18 || abs(value.translation.width) > 36 {
                                withAnimation(.easeOut(duration: 0.16)) { store.message = nil }
                            }
                        }
                )
                .task(id: message) {
                    try? await Task.sleep(nanoseconds: 4_000_000_000)
                    if store.message == message { store.message = nil }
                }
        }
    }

    private func go(_ route: Route) { path.append(route) }

    /// Closes the sheet on the screen, then does the next thing.
    private func leave(_ next: @escaping () -> Void) {
        afterSheet = next
        groupMenu = false
        routeMenu = false
        menuProfile = nil
    }

    private func sheetGone() {
        let next = afterSheet
        afterSheet = nil
        next?()
    }

    /// What was just added is shown: its subscription's servers, or the user's own list for single links
    /// (RawlineMobile selects the group an import went to). From wherever a subscription was added.
    private func reveal(_ added: ProfileStore.Revealed?) {
        guard let added else { return }
        store.revealed = nil
        groupID = added.group
        if added.home, !path.isEmpty { path = NavigationPath() }
    }

    /// A tap on a server: it becomes the selected one, and a running tunnel moves to it.
    private func choose(_ profile: StoredProfile) {
        let changed = store.selected?.id != profile.id
        // The server in use, tapped again: its current connections (RawlineMobile's openConnections).
        if !changed, vpn.status == .connected { return go(.connections) }
        store.select(profile)
        if changed, profile.supported { vpn.reload(store) }
    }

    private func toggle() {
        if vpn.isActive || vpn.switching {
            vpn.disconnect()
        } else if let profile = store.selected {
            Task { await vpn.connect(profile: profile, settings: store.settings) }
        }
    }

    private func poll() async {
        live.clear()
        while vpn.isActive, !Task.isCancelled {
            // The transports' steps from the start, so the caption follows the connection as it comes up.
            live.show(transports: await vpn.transportStatus())
            if vpn.status == .connected { live.show(memory: await vpn.memoryStatus()) }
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
                     checkingHashes: $checkingHashes, choosingTurn: $choosingTurn, sharingQR: $sharingQR, choosingWarp: $choosingWarp, choosingBypass: $choosingBypass, buildingGroup: $buildingGroup,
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
    @AppStorage("showServerAddress") private var showServerAddress = true
    let profile: StoredProfile
    let selected: Bool
    let latency: Int?
    let exitInfo: String?
    /// What the last service check found.
    var services: [ServiceMark] = []
    let pinned: Bool
    let testing: Bool
    var testRun = 0
    /// A speed test measures it or is about to.
    var measuring = false
    /// Its traffic leaves through WARP.
    var warp = false
    var multiSelected = false
    let edit: () -> Void

    var body: some View {
        let split = CountryFlags.split(profile.name)
        HStack(spacing: 0) {
            badge(split.flag).frame(width: 30, height: 30).padding(.leading, 12)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(split.rest).font(.geologica(17, .bold)).lineLimit(1)
                    if warp { WarpMark() }
                }
                if showServerAddress, !addressText.isEmpty {
                    Text(addressText).font(.geologica(12)).foregroundStyle(palette.muted.opacity(0.85)).lineLimit(1)
                }
                Text(subtitle).font(.geologica(13)).foregroundStyle(palette.muted).lineLimit(1)
                if !services.isEmpty { ServiceStrip(marks: services).padding(.top, 2) }
            }
            .padding(.leading, 12).padding(.vertical, showServerAddress && !addressText.isEmpty ? 8 : 10)
            Spacer(minLength: 6)
            // Always in its place, 16 wide as on Android: it fades where it stands instead of flying over the
            // ping and the name while the row moves.
            Image(systemName: "pin.fill").font(.system(size: 12)).foregroundStyle(palette.muted)
                .frame(width: pinned ? 16 : 0).opacity(pinned ? 1 : 0).clipped()
                .accessibilityHidden(!pinned).accessibilityLabel("Закреплён")
            latencyView.frame(minWidth: 52).padding(.leading, 4)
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
        .frame(minHeight: showServerAddress && !addressText.isEmpty ? 68 : 58)
        .glass(MobilePalette.row + 10, tint: multiSelected ? .gray : (selected ? palette.accent : nil))
        .overlay {
            if multiSelected {
                RoundedRectangle(cornerRadius: MobilePalette.row + 10, style: .continuous)
                    .fill(Color.gray.opacity(0.22))
                    .overlay(RoundedRectangle(cornerRadius: MobilePalette.row + 10, style: .continuous).strokeBorder(Color.gray.opacity(0.7), lineWidth: 1.5))
                    .allowsHitTesting(false)
            }
        }
        .contentShape(Rectangle())
        .movesAsOne()
    }

    private var addressText: String {
        if profile.isGroup || profile.type == "chain" || profile.type == "autoselector" { return "" }
        if profile.type == "dpi" {
            let strategy = DpiClient.strategyName(DpiClient.outbound(profile))
            return strategy == profile.name ? "" : strategy
        }
        let direct = WarpProfiles.address(profile)
        if !direct.isEmpty { return direct }
        guard let root = ProfileFormFields.object(profile.json) else { return "" }
        if let xray = root["xray"] as? [String: Any],
           let settings = xray["settings"] as? [String: Any] {
            let entry = (settings["vnext"] as? [[String: Any]])?.first ?? (settings["servers"] as? [[String: Any]])?.first
            if let host = entry?["address"] as? String, !host.isEmpty {
                let port = entry?["port"] as? Int
                return (host.contains(":") ? "[\(host)]" : host) + (port.map { ":\($0)" } ?? "")
            }
        }
        if let carrier = root["carrier"] as? [String: Any] {
            let host = (carrier["host"] as? String) ?? (carrier["server"] as? String) ?? ""
            if !host.isEmpty {
                let port = (carrier["port"] as? Int) ?? (carrier["peer"] as? Int) ?? (carrier["server_port"] as? Int)
                return (host.contains(":") ? "[\(host)]" : host) + (port.map { ":\($0)" } ?? "")
            }
        }
        return ""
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
        } else if measuring {
            // As on the desktop: the ping it already has, and the gauge beside it.
            HStack(spacing: 4) {
                if let latency { latencyText(latency) }
                SpeedGauge()
            }
            .transition(.opacity)
        } else if let latency {
            latencyText(latency).transition(.opacity)
        }
    }

    @ViewBuilder private func latencyText(_ latency: Int) -> some View {
        if latency > 0 {
            Text("\(latency) ms").font(.geologica(13)).foregroundStyle(Self.color(latency))
        } else {
            Text("недоступен").font(.geologica(12)).foregroundStyle(palette.muted)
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
                     "openvpn": "OpenVPN", "openconnect": "OpenConnect", "masque": "MASQUE", "masque-client": "MASQUE IP", "warp": "WARP", "qwdtt": "qWDTT",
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
    /// The buttons are made when the row is first swiped, not for every row a list opens with.
    @State private var swiped = false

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
        content()
            // While the buttons show, a tap on the row only closes them (RawlineMobile), it does not pick the server.
            .overlay {
                if offset != 0 {
                    Color.clear.contentShape(Rectangle())
                        .onTapGesture { withAnimation(settle) { close() }; if open == id { open = nil } }
                }
            }
            .offset(x: x)
            // Placed behind the sliding row so the action buttons match its exact dynamic height.
            .background {
                ZStack {
                    if swiped, !shownLeading.isEmpty {
                        HStack(spacing: 6) { ForEach(shownLeading) { action in actionButton(action) } }
                            .padding(.vertical, 3)
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
                            .opacity(x > 0 ? min(1, x / leftWidth) : 0)
                            .mask(alignment: .leading) { Rectangle().frame(width: max(0, x)) }
                    }
                    if swiped, !trailing.isEmpty {
                        HStack(spacing: 6) { ForEach(trailing) { action in actionButton(action) } }
                            .padding(.vertical, 3)
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .trailing)
                            .opacity(x < 0 ? min(1, -x / rightWidth) : 0)
                            .mask(alignment: .trailing) { Rectangle().frame(width: max(0, -x)) }
                    }
                }
            }
        // Recognized by the list itself (ListGestures.swift), so the list keeps its scroll.
        .background(RowProbeView(swipe: RowSwipe(
            allows: { x in offset != 0 || (x > 0 ? !shownLeading.isEmpty : !trailing.isEmpty) },
            changed: { x in
                if !swiped { swiped = true }
                var t = x
                if shownLeading.isEmpty, offset + t > 0 { t = -offset }
                if trailing.isEmpty, offset + t < 0 { t = -offset }
                drag = t
            },
            ended: { x, speed in
                swiped = true
                // A quick flick opens a side as a long pull does.
                let total = offset + drag + max(-60, min(60, speed * 0.06))
                withAnimation(settle) {
                    drag = 0
                    if total > leftWidth * 0.35, !shownLeading.isEmpty { offset = leftWidth; open = id }
                    else if total < -rightWidth * 0.4, !trailing.isEmpty { offset = -rightWidth; open = id }
                    else { close() }
                }
            })))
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
                .frame(width: button).frame(minHeight: 52, maxHeight: .infinity).glass(26, tint: action.color)
            } else {
                MobileIcon(action.symbol, size: 22).foregroundStyle(action.color)
                    .frame(width: button).frame(minHeight: 52, maxHeight: .infinity).glass(26, tint: action.color)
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
    @Binding var choosingTurn: StoredProfile?
    @Binding var sharingQR: StoredProfile?
    @Binding var choosingWarp: Bool
    @Binding var choosingBypass: Bool
    @Binding var buildingGroup: Bool
    @Binding var scanning: Bool
    @Binding var qrPhoto: PhotosPickerItem?
    @Binding var pickingQRPhoto: Bool
    @Binding var importingFile: Bool
    @Binding var sharing: ShareTarget?
    @State private var accountImportPassword = ""

    func body(content: Content) -> some View {
        content
            .sheet(isPresented: $choosingWarp) { NavigationStack { WarpView() }.environmentObject(store).mobileThemed() }
            .sheet(isPresented: $choosingBypass) { NavigationStack { DpiView() }.environmentObject(store).mobileThemed() }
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
            .sheet(item: $choosingTurn) { TurnChoiceSheet(profile: $0).mobileThemed() }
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
            .alert("Импорт привязок", isPresented: Binding(get: { store.pendingAccountTransfer != nil }, set: { if !$0 { store.pendingAccountTransfer = nil } })) {
                SecureField("Пароль шифрования", text: $accountImportPassword)
                Button("Отмена", role: .cancel) { store.pendingAccountTransfer = nil; accountImportPassword = "" }
                Button("Импортировать") {
                    let payload = store.pendingAccountTransfer ?? ""
                    let pass = accountImportPassword
                    store.pendingAccountTransfer = nil
                    accountImportPassword = ""
                    do {
                        let count = try AccountTransfer.importPayload(payload, password: pass)
                        store.message = "Импортировано аккаунтов: \(count)"
                    } catch {
                        store.message = error.localizedDescription
                    }
                }
            } message: {
                Text("Введите пароль, заданный при экспорте аккаунтов.")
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
        list.append(.choice(String(localized: "Профили"), "doc.on.doc") { copy(members().compactMap(\.shareLink).joined(separator: "\n")) })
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

extension View {
    /// The view moves and fades as one piece: its parts do not each animate to their own new places.
    @ViewBuilder func movesAsOne() -> some View {
        if #available(iOS 17.0, *) { geometryGroup() } else { transformEffect(.identity) }
    }

    /// A scroll view that springs even when its content is shorter than it (iOS 16.4+ says so outright).
    /// Scrolls (and bounces) only when the content is longer than the view.
    @ViewBuilder func bouncesWhenLonger() -> some View {
        if #available(iOS 16.4, *) { scrollBounceBehavior(.basedOnSize) } else { self }
    }
}

/// The profile list's protocol line, as RawlineMobile's Outbound.displayProtocol: "VLESS / XHTTP / Reality",
/// "Trojan / TCP / TLS"; protocols without a stream show their name alone ("Hysteria 2", "MRTT (VK)").
enum ProtocolLabel {
    private final class Made {
        let json: String, label: String
        init(_ json: String, _ label: String) { (self.json, self.label) = (json, label) }
    }
    private static let made: NSCache<NSUUID, Made> = {
        let cache = NSCache<NSUUID, Made>()
        cache.countLimit = 3000
        return cache
    }()

    /// Kept while the server stays as it is: a list asks for it with every redraw, and it takes reading the whole JSON,
    /// for an auto-select group that of all its servers.
    static func of(_ profile: StoredProfile) -> String {
        let key = profile.id as NSUUID
        if let hit = made.object(forKey: key), hit.json == profile.json { return hit.label }
        let label = make(profile)
        made.setObject(Made(profile.json, label), forKey: key)
        return label
    }

    private static func make(_ profile: StoredProfile) -> String {
        guard let root = ProfileFormFields.object(profile.json) else { return ServerRow.protocolName(profile.type) }
        let out = root["outbound"] as? [String: Any] ?? [:]
        let xray = root["xray"] as? [String: Any]
        let carrier = root["carrier"] as? [String: Any] ?? [:]
        let type = profile.type
        let name = displayType(type, out: out, xray: xray, carrier: carrier, members: root["members"] as? [Any])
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
    static func displayType(_ type: String, out: [String: Any], xray: [String: Any]?, carrier: [String: Any], members: [Any]? = nil) -> String {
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
        case "urltest":
            let servers = (members ?? []).count
            return servers > 0 ? String(localized: "Автовыбор · серверов: \(servers)") : "Auto Selector"
        case "qwdtt":
            // Came by an old wdtt:// link, which does not name its engine.
            if let engine = carrier["wdtt_engine"] as? String {
                return engine.isEmpty ? "WDTT ???" : "WDTT · qWDTT (" + (str(carrier["mode"]) == "wg" ? "WG" : "RAW") + ")"
            }
            let wdtt = carrier["wdtt_link"] as? Bool ?? false
            return (wdtt ? "WDTT" : "qWDTT") + (str(carrier["mode"]) == "wg" ? " (WG)" : " (RAW)")
        case "mrtt":
            let provider = str(carrier["provider"])
            return "MRTT (" + (provider == "max" ? "MAX" : provider == "teams" ? "VK Teams" : "VK") + ")"
        case "freeturn":
            let provider = str((carrier["core"] as? [String: Any])?["provider"] ?? carrier["provider"])
            return "FreeTurn (" + (provider == "direct" ? "Direct" : "VK") + ")"
        case "wdttplus":
            let legacy = carrier["legacy"] as? Bool ?? false
            let engine = str(carrier["engine"])
            if !legacy || engine != "qwdtt" { return "TARVIS (WDTT Plus)" }
            return "WDTT · qWDTT (" + (str(carrier["mode"]) == "raw" ? "RAW" : "WG") + ")"
        case "csqtt":
            let version = str(carrier["csqtt_version"]).isEmpty ? str(carrier["version"]) : str(carrier["csqtt_version"])
            let turn = str(carrier["turn_transport"]).uppercased()
            let unknown = version.isEmpty && str(carrier["protocol_variant"]).isEmpty
            let head = unknown ? "CSQTT ???" : version == "2.1.9" ? "CSQTT 2.1.9" : version == "2.5.3" ? "CSQTT csqttr 2.5.3" : version == "3.0.0" ? "CSQTT csqttr 3.1"
                : version == "2.6.0" ? "CSQTT Sanity" : "CSQTT 2.5.0"
            return turn.isEmpty ? head : head + " (" + turn + ")"
        case "openfluxkey": return "OpenFlux Key"
        case "s3bypass": return "S3 Bypass"
        case "ipsec": return "IKEv2"
        case "l2tp": return "L2TP, L2TP/IPsec"
        case "sudoku": return "Sudoku"
        case "dpi": return DpiClient.kindTitle(str(out["engine"]))
        default: return ServerRow.protocolName(type)
        }
    }
}
