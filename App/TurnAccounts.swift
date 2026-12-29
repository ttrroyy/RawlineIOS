import SwiftUI

/// The services whose calls hand out a TURN relay. A relay has one form whatever service it comes from, so every
/// transport that goes through TURN (TurnChoice.types) runs on any of them.
enum TurnService: String, Identifiable {
    case teams, first, second

    var id: String { rawValue }

    var title: String {
        switch self {
        case .teams: return "VK Teams"
        case .first: return "VK"
        case .second: return "MAX"
        }
    }

    var detail: String {
        switch self {
        case .teams: return String(localized: "Гостевые звонки, вход не нужен")
        case .first: return String(localized: "Вход в свой аккаунт")
        case .second: return String(localized: "Вход в свой аккаунт и группа для звонков")
        }
    }

    var symbol: String {
        switch self {
        case .teams: return "person.crop.circle.badge.checkmark"
        case .first: return "person.crop.circle"
        case .second: return "person.2.circle"
        }
    }
}

/// Where a server takes its TURN from: what its profile says, Teams' guest calls, or an account of the lab. Kept
/// by the server's id, which a subscription's update keeps, and apart from the server, so neither a link nor a
/// QR code carries it and two copies of one server have a choice each.
enum TurnChoice: Hashable {
    case profile, teams, first(Int), second(Int)

    /// The transports that go through a TURN relay (rlios turnKinds).
    static let types: Set<String> = VKAccountChoice.teamsTypes

    static func takes(_ profile: StoredProfile) -> Bool {
        types.contains(profile.type) && !direct(((try? JSONSerialization.jsonObject(with: Data(profile.json.utf8))) as? [String: Any]) ?? [:])
            || (profile.isGroup && types.contains { profile.json.contains("\"type\":\"\($0)\"") })
    }

    /// FreeTurn set to dial its server itself: no relay, so no account either.
    static func direct(_ fields: [String: Any]) -> Bool {
        guard fields["type"] as? String == "freeturn", let carrier = fields["carrier"] as? [String: Any] else { return false }
        // Its own settings lie in "core".
        return ((carrier["core"] as? [String: Any])?["provider"] ?? carrier["provider"]) as? String == "direct"
    }

    static func of(_ profile: StoredProfile) -> TurnChoice {
        if let slot = VKAccountChoice.slot(for: profile) { return slot == 0 ? .teams : .first(slot) }
        if let slot = MAXAccountChoice.slot(for: profile) { return .second(slot) }
        return .profile
    }

    static func set(_ choice: TurnChoice, for profile: StoredProfile) {
        var first: Int?, second: Int?
        switch choice {
        case .profile: break
        case .teams: first = 0
        case .first(let slot): first = slot
        case .second(let slot): second = slot
        }
        VKAccountChoice.set(first, for: profile)
        MAXAccountChoice.set(second, for: profile)
    }

    /// The choices of the servers there are, each by its server's id (ChoiceKeys).
    static func settle(_ profiles: [StoredProfile]) {
        let servers = profiles.map { ChoiceKeys.Server(id: $0.id.uuidString, link: $0.link) }
        VKAccountChoice.change { ChoiceKeys.byServer($0, servers: servers) }
        MAXAccountChoice.change { ChoiceKeys.byServer($0, servers: servers) }
    }

    /// A restored backup brings the same servers under new ids.
    static func replace(_ old: [StoredProfile], with new: [StoredProfile]) {
        let was = old.map { ChoiceKeys.Server(id: $0.id.uuidString, link: $0.link) }
        let now = new.map { ChoiceKeys.Server(id: $0.id.uuidString, link: $0.link) }
        VKAccountChoice.change { ChoiceKeys.replaced($0, old: was, new: now) }
        MAXAccountChoice.change { ChoiceKeys.replaced($0, old: was, new: now) }
    }

    /// What the server will really run on. A profile that names no source of its own runs on Teams; one that
    /// asks for an account takes the first added one, and Teams while there has never been one: the servers of a
    /// removed account keep its slot (TurnAccounts.remove) and say so.
    @MainActor
    static func effective(_ profile: StoredProfile) -> TurnChoice {
        let choice = of(profile)
        guard choice == .profile, !profile.isGroup else { return choice }
        switch own(profile) {
        case "teams": return .teams
        case "vk": return VKAccountStore.linked.first.map { TurnChoice.first($0.slot) } ?? removed("vk").map { TurnChoice.first($0) } ?? .teams
        case "max": return MAXAccountStore.shared.linkedSlots.first.map { TurnChoice.second($0) } ?? removed("max").map { TurnChoice.second($0) } ?? .teams
        default: return .profile
        }
    }

    private static let removedKey = "turn-accounts-removed"

    /// The slot of the last account of a service that was here and is not: a server added later that asks for the
    /// service says so too, instead of running on Teams.
    static func removed(_ account: String) -> Int? {
        UserDefaults.standard.dictionary(forKey: removedKey)?[account] as? Int
    }

    static func setRemoved(_ account: String, slot: Int) {
        var all = UserDefaults.standard.dictionary(forKey: removedKey) ?? [:]
        all[account] = slot
        UserDefaults.standard.set(all, forKey: removedKey)
    }

    /// The account chosen for a server is not on this device any more.
    @MainActor
    var isGone: Bool {
        switch self {
        case .profile, .teams: return false
        case .first(let slot): return VKAccountStore.slot(slot).session == nil
        case .second(let slot): return MAXAccountStore.shared.bindings[slot] == nil
        }
    }

    /// The profile's own "account"; nil when it has call links or the server's account.
    static func own(_ profile: StoredProfile) -> String? {
        ((try? JSONSerialization.jsonObject(with: Data(profile.json.utf8))) as? [String: Any])?["account"] as? String
    }
}

/// «Источник TURN» in a server's settings: the row opens the choice, its arrow the buttons that bind an account. This is
/// the one place accounts are added; a new one is not chosen by itself.
struct TurnAccountSection: View {
    @Environment(\.palette) private var palette
    let profile: StoredProfile
    @ObservedObject private var events = AccountEvents.shared
    @ObservedObject private var second = MAXAccountStore.shared
    @State private var tick = 0
    @State private var choosing = false
    @State private var unfolded = false
    @State private var warning = false
    @AppStorage("max-risk-accepted") private var riskAccepted = false
    @State private var signingIn: TurnSignIn?
    @State private var removing: TurnChoice?
    @State private var bound: TurnChoice?

    var body: some View {
        Section {
            // One row of the form, not one for each part: the buttons unfold inside the source's own block.
            VStack(alignment: .leading, spacing: 0) {
                source
                if let bound, bound != chosen {
                    Text("Аккаунт привязан. Чтобы работать через него, выберите его в «Источнике TURN».").font(.footnote).foregroundStyle(.secondary)
                        .padding(.bottom, 8)
                }
                if unfolded {
                    VStack(alignment: .leading, spacing: 0) {
                        Rectangle().fill(palette.muted.opacity(0.25)).frame(height: 0.5).padding(.vertical, 4)
                        if let signedIn { button(String(localized: "Войти заново"), symbol: "arrow.clockwise") { signingIn = signedIn } }
                        button(String(localized: "Привязать аккаунт VK"), detail: TurnService.first.detail, symbol: TurnService.first.symbol) { ask(.first) }
                        button(String(localized: "Привязать аккаунт MAX"), detail: TurnService.second.detail, symbol: TurnService.second.symbol) { ask(.second) }
                    }
                    .transition(.opacity)
                }
            }
            .clipped()
            // Each button takes its own taps, not the whole row's.
            .buttonStyle(.plain)
        } footer: {
            Text("Через какой сервис идёт этот сервер. Выбор действует сразу и со следующего подключения. Привязка аккаунта источник не меняет. Привязанный аккаунт доступен всем серверам и остаётся в лаборатории аккаунтов, даже если удалить сервер.")
        }
        .mobileRow()
    }

    private var source: some View {
        HStack(spacing: 8) {
            Button { choosing = true } label: {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Источник TURN").font(.geologica(16)).foregroundStyle(palette.text)
                        Text(verbatim: state.text).font(.geologica(14)).foregroundStyle(state.failed ? Color.red : palette.accent)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 4)
                    HStack(spacing: 4) {
                        Text("Выбрать").font(.geologica(13, .medium)).foregroundStyle(palette.muted)
                        Image(systemName: "chevron.right").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.muted)
                    }
                }
                .padding(.vertical, 4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .contextMenu {
                if let signedIn {
                    Button { signingIn = signedIn } label: { Label("Войти заново", systemImage: "arrow.clockwise") }
                    if !chosen.isGone {
                        Button(role: .destructive) { removing = chosen } label: { Label("Удалить", systemImage: "trash") }
                    }
                }
            }
            .sheet(isPresented: $choosing) {
                TurnChoiceSheet(profile: profile) { tick += 1 }
                    .presentationDetents([.fraction(0.75), .large])
                    .presentationDragIndicator(.visible)
                    .mobileThemed()
            }
            Button { withAnimation(.easeInOut(duration: 0.18)) { unfolded.toggle() } } label: {
                Image(systemName: "person.badge.plus").font(.system(size: 15, weight: .medium)).foregroundStyle(unfolded ? palette.accent : palette.muted)
                    .frame(width: 40, height: 40)
                    .background(Circle().fill(palette.muted.opacity(0.12)))
                    .contentShape(Rectangle())
            }
            .accessibilityLabel("Привязать аккаунт")
            .accessibilityValue(unfolded ? Text("Развёрнуто") : Text("Свёрнуто"))
            .sheet(item: $signingIn) { signIn in
                TurnSignInView(signIn: signIn) { bound = $0; tick += 1 }.mobileThemed()
            }
        }
        .confirmationDialog("Удалить аккаунт?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible) {
            Button("Удалить", role: .destructive) {
                if let removing { TurnAccounts.remove(removing) }
                tick += 1
            }
            Button("Отмена", role: .cancel) {}
        } message: { Text("Он удалится с этого устройства для всех серверов.") }
        .alert("Риск блокировки аккаунта", isPresented: $warning) {
            Button("Продолжить", role: .destructive) {
                riskAccepted = true
                // The window opens once the warning has gone.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) { signIn(to: .second) }
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Туннель создаёт звонок в вашей группе неофициальными методами веб-клиента. Это нарушает правила сервиса и может привести к ограничению аккаунта. Используйте второстепенный.")
        }
    }

    private func button(_ title: String, detail: String? = nil, symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title)
                    if let detail { Text(verbatim: detail).font(.footnote).foregroundStyle(.secondary) }
                }
            } icon: { Image(systemName: symbol) }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
        }
    }

    /// Read anew after every choice (tick) and every change of the accounts (events).
    private var chosen: TurnChoice {
        _ = tick
        return TurnChoice.effective(profile)
    }

    /// What the server runs on, in words.
    private var state: (text: String, failed: Bool) {
        let gone = String(localized: "аккаунт отвязан: привяжите снова или выберите VK Teams")
        switch chosen {
        case .profile: return (String(localized: "Как в профиле (по умолчанию)"), false)
        case .teams: return (String(localized: "VK Teams (без аккаунта)"), false)
        case .first(let slot):
            let store = VKAccountStore.slot(slot)
            return chosen.isGone ? (TurnService.first.title + ": " + gone, true) : (store.title + "\n" + store.status, store.expired)
        case .second(let slot):
            return chosen.isGone ? (TurnService.second.title + ": " + gone, true) : (second.title(slot) + "\n" + second.detail(slot), false)
        }
    }

    /// The sign-in of the server's own account again, into its slot: the other servers that ran on it work again, too.
    private var signedIn: TurnSignIn? {
        switch chosen {
        case .profile, .teams: return nil
        case .first(let slot): return TurnSignIn(service: .first, slot: slot)
        case .second(let slot): return TurnSignIn(service: .second, slot: slot)
        }
    }

    private func ask(_ service: TurnService) {
        if service == .second, !riskAccepted { warning = true } else { signIn(to: service) }
    }

    private func signIn(to service: TurnService) {
        // Into the slot of this server's removed account, if it had one.
        signingIn = chosen.isGone && signedIn?.service == service ? signedIn : TurnSignIn(service: service, slot: nil)
    }
}

@MainActor
enum TurnAccounts {
    /// Saves an account so that no server changes its source for it: those that ran on Teams only because the service had
    /// no account yet stay on Teams.
    static func binding<Slot>(_ account: String, save: () throws -> Slot) throws -> Slot {
        let onTeams = following(account).filter { TurnChoice.effective($0) == .teams }
        let slot = try save()
        VKAccountChoice.keep(0, for: onTeams)
        return slot
    }

    static func remove(_ choice: TurnChoice) {
        switch choice {
        case .profile, .teams: break
        case .first(let slot):
            let done = VKAccountStore.slot(slot).unlink()
            if done, VKAccountStore.linked.isEmpty {
                VKAccountChoice.keep(slot, for: following("vk"))
                TurnChoice.setRemoved("vk", slot: slot)
            }
            AccountEvents.shared.removed(done)
        case .second(let slot):
            let done = MAXAccountStore.shared.unlink(slot: slot)
            if done, MAXAccountStore.shared.linkedSlots.isEmpty {
                MAXAccountChoice.keep(slot, for: following("max"))
                TurnChoice.setRemoved("max", slot: slot)
            }
            AccountEvents.shared.removed(done)
        }
    }

    /// The servers that ran on the first account of a service without having chosen it. The last one is gone: they
    /// keep its slot, or they would go on over Teams without a word.
    private static func following(_ account: String) -> [StoredProfile] {
        ProfileStore.shared.db.profiles.filter {
            !$0.isGroup && TurnChoice.types.contains($0.type) && TurnChoice.of($0) == .profile && TurnChoice.own($0) == account
        }
    }
}

/// A sign-in window to open: the service, and the slot whose account signs in again (nil: a new one).
struct TurnSignIn: Identifiable, Hashable {
    let service: TurnService
    var slot: Int?
    var id: String { service.rawValue + "\(slot ?? 0)" }
}

/// Signing in from the server's list, for the first time or again: a window of its own.
struct TurnSignInView: View {
    let signIn: TurnSignIn
    let done: (TurnChoice) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            TurnSignInPage(signIn: signIn) { done($0); dismiss() }
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } } }
        }
    }
}

/// The service's own sign-in page; the account is saved once the service has confirmed it.
struct TurnSignInPage: View {
    let signIn: TurnSignIn
    let done: (TurnChoice) -> Void
    @State private var status: String?
    @State private var checking = false
    @State private var error: String?
    @State private var attempt = 0

    var body: some View {
        VStack(spacing: 0) {
            if let status {
                Text(verbatim: status).font(.footnote).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center).frame(maxWidth: .infinity).padding(8)
            }
            Group {
                if signIn.service == .second {
                    MAXWebView(status: $status, finished: saveSecond)
                } else {
                    VKWebView(status: $status, signedIn: verifyFirst)
                }
            }
            .id(attempt)
            .overlay { if checking { ProgressView().controlSize(.large).padding(24).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16)) } }
            .allowsHitTesting(!checking)
            .ignoresSafeArea(edges: .bottom)
        }
        .navigationTitle("Вход в аккаунт")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { status = nil; attempt += 1 } label: { Image(systemName: "arrow.clockwise") }
                    .accessibilityLabel("Начать вход заново").disabled(checking)
            }
        }
        .alert("Аккаунт не добавлен", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(verbatim: error ?? "") }
    }

    /// True once the account is saved; false leaves the page open for another try.
    @MainActor
    private func verifyFirst(_ cookies: [VKWebSession.Cookie], _ agent: String) async -> Bool {
        guard !checking else { return false }
        checking = true
        defer { checking = false }
        status = String(localized: "Проверяем вход…")
        guard let account = await VKWebSession.verify(cookies, agent: agent) else {
            status = String(localized: "Сервис не подтвердил вход. Проверьте сеть и завершите вход на странице.")
            return false
        }
        do {
            for slot in VKAccountStore.available { try VKAccountStore.slot(slot).reload() }
            let slot = try TurnAccounts.binding("vk") { try VKAccountStore.save(account, replacing: signIn.slot) }
            AccountEvents.shared.changed()
            done(.first(slot))
            return true
        } catch {
            status = nil
            self.error = error.localizedDescription
            return true
        }
    }

    @MainActor
    private func saveSecond(_ binding: MAXAccountStore.Binding) {
        do {
            let store = MAXAccountStore.shared
            try store.reload()
            guard let slot = signIn.slot ?? store.freeSlot else { throw VKError(String(localized: "Нет свободного места: удалите один из девяти аккаунтов")) }
            try TurnAccounts.binding("max") { try store.save(binding, slot: slot) }
            AccountEvents.shared.changed()
            done(.second(slot))
        } catch { self.error = error.localizedDescription }
    }
}

/// The same choice from the server's menu on the home screen: only what is there already, new accounts are added in the
/// server's settings.
struct TurnChoiceSheet: View {
    let profile: StoredProfile
    var changed: () -> Void = {}

    var body: some View {
        ChoiceSheet(title: Text("Источник TURN"), options: options.map { (Text(verbatim: $0.0), $0.1) },
                    chosen: TurnChoice.effective(profile)) { TurnChoice.set($0, for: profile); changed() }
    }

    private var options: [(String, TurnChoice)] {
        var list: [(String, TurnChoice)] = []
        if profile.isGroup || !["teams", "vk", "max"].contains(TurnChoice.own(profile) ?? "") {
            list.append((String(localized: "Как в профиле"), .profile))
        }
        list.append((String(localized: "VK Teams (без аккаунта)"), .teams))
        list += VKAccountStore.linked.map { ($0.title, .first($0.slot)) }
        list += MAXAccountStore.shared.linkedSlots.map { (MAXAccountStore.shared.title($0), .second($0)) }
        let chosen = TurnChoice.effective(profile)
        if chosen.isGone {
            let service: TurnService = { if case .second = chosen { return .second } else { return .first } }()
            list.append((String(localized: "\(service.title): аккаунт отвязан"), chosen))
        }
        return list
    }
}
