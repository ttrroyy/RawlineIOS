import SwiftUI

/// The services whose calls hand out a TURN relay. A relay has one form whatever service it comes from, so every
/// transport that goes through TURN (TurnChoice.types) runs on any of them; the user names the service, or pastes a
/// link of it, only when adding an account.
enum TurnService: String, CaseIterable, Identifiable {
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

    /// What people call the service.
    private var names: [String] {
        switch self {
        case .teams: return ["vk teams", "teams", "вк тимс", "тимс", "myteam"]
        case .first: return ["vk", "vkontakte", "вк", "вконтакте"]
        case .second: return ["max", "макс", "oneme"]
        }
    }

    private var hosts: [String] {
        switch self {
        case .teams: return ["myteam.mail.ru", "teams.vk.com", "teams.vk.ru"]
        case .first: return ["vk.com", "vk.ru", "vk.me", "vkontakte.ru"]
        case .second: return ["max.ru", "oneme.ru"]
        }
    }

    /// The services a typed name or a pasted link means.
    static func matching(_ text: String) -> [TurnService] {
        let query = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return [] }
        if query.contains("/") || query.contains("."), let host = Self.host(query) {
            // Teams' own hosts are parts of the first service's: the more exact one wins.
            return allCases.first { service in service.hosts.contains { host == $0 || host.hasSuffix("." + $0) } }.map { [$0] } ?? []
        }
        return allCases.filter { service in service.names.contains { $0.hasPrefix(query) } }
    }

    private static func host(_ text: String) -> String? {
        URLComponents(string: text.contains("://") ? text : "https://" + text)?.host
    }
}

/// Where a server takes its TURN from: what its profile says, Teams' guest calls, or an account of the lab. Kept
/// by the server's link, so a subscription's update leaves it, and apart from the server, so neither a link nor a
/// QR code carries it.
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

    /// What the server will really run on. A profile that names no source of its own runs on Teams; one that
    /// asks for an account takes the first added one, and Teams while there is none.
    @MainActor
    static func effective(_ profile: StoredProfile) -> TurnChoice {
        let choice = of(profile)
        guard choice == .profile, !profile.isGroup else { return choice }
        switch own(profile) {
        case "teams": return .teams
        case "vk": return VKAccountStore.linked.first.map { TurnChoice.first($0.slot) } ?? .teams
        case "max": return MAXAccountStore.shared.linkedSlots.first.map { TurnChoice.second($0) } ?? .teams
        default: return .profile
        }
    }

    /// The profile's own "account"; nil when it has call links or the server's account.
    static func own(_ profile: StoredProfile) -> String? {
        ((try? JSONSerialization.jsonObject(with: Data(profile.json.utf8))) as? [String: Any])?["account"] as? String
    }
}

/// «TURN аккаунт» in a server's settings: what it runs on, and the one place accounts are added.
struct TurnAccountSection: View {
    let profile: StoredProfile
    @ObservedObject private var inbox = AccountImportInbox.shared
    @ObservedObject private var second = MAXAccountStore.shared
    @State private var tick = 0
    @State private var adding = false
    @State private var signingIn: TurnSignIn?
    @State private var removing: TurnChoice?

    var body: some View {
        Section {
            if profile.isGroup || !["teams", "vk", "max"].contains(TurnChoice.own(profile) ?? "") {
                row(.profile, title: String(localized: "Как в профиле"), detail: String(localized: "Ссылки на звонки или аккаунт сервера"))
            }
            row(.teams, title: TurnService.teams.title, detail: String(localized: "Без аккаунта, по умолчанию"))
            ForEach(VKAccountStore.linked, id: \.slot) { store in
                row(.first(store.slot), title: store.title, detail: store.status, failed: store.expired)
            }
            ForEach(second.linkedSlots, id: \.self) { slot in
                row(.second(slot), title: second.title(slot), detail: second.detail(slot))
            }
            // The windows hang on this row alone: on the section they would hang on every row of it.
            Button { adding = true } label: { Label("Добавить TURN аккаунт", systemImage: "plus") }
                .sheet(isPresented: $adding) {
                    AddTurnAccountView { choose($0) }.mobileThemed()
                }
                .sheet(item: $signingIn) { signIn in
                    TurnSignInView(signIn: signIn) { choose($0) }.mobileThemed()
                }
                .confirmationDialog("Удалить аккаунт?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                                    titleVisibility: .visible) {
                    Button("Удалить", role: .destructive) {
                        if let removing { TurnAccounts.remove(removing) }
                        tick += 1
                    }
                    Button("Отмена", role: .cancel) {}
                } message: { Text("Он удалится с этого устройства для всех серверов.") }
        } header: {
            Text("TURN аккаунт")
        } footer: {
            Text("Через какой сервис идёт этот сервер. Выбор действует сразу и со следующего подключения. Добавленный аккаунт доступен всем серверам и остаётся в лаборатории аккаунтов, даже если удалить сервер. Удерживайте аккаунт, чтобы войти заново или удалить его.")
        }
        .mobileRow()
    }

    /// Read anew after every choice (tick) and every change of the accounts (inbox).
    private var chosen: TurnChoice {
        _ = tick
        return TurnChoice.effective(profile)
    }

    private func choose(_ choice: TurnChoice) {
        TurnChoice.set(choice, for: profile)
        tick += 1
    }

    @ViewBuilder
    private func row(_ choice: TurnChoice, title: String, detail: String, failed: Bool = false) -> some View {
        let button = Button { choose(choice) } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title)
                    Text(verbatim: detail).font(.footnote).foregroundStyle(failed ? Color.red : Color.secondary)
                }
                Spacer(minLength: 8)
                ChoiceMark(chosen == choice)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen == choice ? .isSelected : [])
        switch choice {
        case .profile, .teams: button
        case .first(let slot):
            button.contextMenu {
                Button { signingIn = TurnSignIn(service: .first, slot: slot) } label: { Label("Войти заново", systemImage: "arrow.clockwise") }
                Button(role: .destructive) { removing = choice } label: { Label("Удалить", systemImage: "trash") }
            }
        case .second(let slot):
            button.contextMenu {
                Button { signingIn = TurnSignIn(service: .second, slot: slot) } label: { Label("Войти заново", systemImage: "arrow.clockwise") }
                Button(role: .destructive) { removing = choice } label: { Label("Удалить", systemImage: "trash") }
            }
        }
    }
}

@MainActor
enum TurnAccounts {
    static func remove(_ choice: TurnChoice) {
        switch choice {
        case .profile, .teams: break
        case .first(let slot): AccountImportInbox.shared.removed(VKAccountStore.slot(slot).unlink())
        case .second(let slot): AccountImportInbox.shared.removed(MAXAccountStore.shared.unlink(slot: slot))
        }
    }
}

/// A sign-in window to open: the service, and the slot whose account signs in again.
struct TurnSignIn: Identifiable, Hashable {
    let service: TurnService
    var slot: Int?
    var id: String { service.rawValue + "\(slot ?? 0)" }
}

/// «Добавить TURN аккаунт»: the service appears as its name or link is typed.
struct AddTurnAccountView: View {
    let done: (TurnChoice) -> Void
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var inbox = AccountImportInbox.shared
    @State private var query = ""
    @State private var signIn: TurnSignIn?
    @State private var warning = false
    @State private var importing = false
    @State private var scanning = false
    @State private var before: Int?
    @FocusState private var typing: Bool
    @AppStorage("max-risk-accepted") private var riskAccepted = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Название сервиса или ссылка", text: $query)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($typing)
                        .onSubmit { if let only = found.first, found.count == 1 { open(only) } }
                    ForEach(found) { service in
                        Button { open(service) } label: {
                            Label {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: service.title)
                                    Text(verbatim: service.detail).font(.footnote).foregroundStyle(.secondary)
                                }
                            } icon: { Image(systemName: service.symbol) }
                        }
                        .buttonStyle(.plain)
                    }
                    if found.isEmpty, query.trimmingCharacters(in: .whitespaces).count > 1 {
                        Text("Такой сервис пока не поддерживается").foregroundStyle(.secondary)
                    }
                } footer: {
                    Text("Начните вводить название или вставьте ссылку сервиса: поддерживаемый появится в списке.")
                }.mobileRow()
                Section {
                    PasteButton(payloadType: String.self) { strings in
                        guard let text = strings.first else { return }
                        Task { @MainActor in inbox.offer(text, fromClipboard: true) }
                    }
                    Button { scanning = true } label: { Label("Сканировать QR", systemImage: "qrcode.viewfinder") }
                    Button { importing = true } label: { Label("Импорт из файла", systemImage: "square.and.arrow.down") }
                } header: {
                    Text("Готовый профиль аккаунтов")
                }.mobileRow()
            }
            .mobileForm()
            .navigationTitle("Добавить TURN аккаунт")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } } }
            .navigationDestination(isPresented: Binding(get: { signIn != nil }, set: { if !$0 { signIn = nil } })) {
                if let signIn {
                    TurnSignInPage(signIn: signIn) { choice in finish(choice) }
                }
            }
            .alert("Риск блокировки аккаунта", isPresented: $warning) {
                Button("Продолжить", role: .destructive) { riskAccepted = true; signIn = TurnSignIn(service: .second) }
                Button("Отмена", role: .cancel) {}
            } message: {
                Text("Туннель создаёт звонок в вашей группе неофициальными методами веб-клиента. Это нарушает правила сервиса и может привести к ограничению аккаунта. Используйте второстепенный.")
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.rawlineAccounts, .json, .plainText, .data]) { picked in
                guard case .success(let url) = picked else { return }
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                do { inbox.offer(try TransferFile.text(url, limit: 1 << 20), delay: 0.4) }
                catch { inbox.tell(error.localizedDescription, delay: 0.4) }
            }
            .sheet(isPresented: $scanning) {
                QRScannerView { code in
                    scanning = false
                    // After the camera's sheet is gone, so the question has a screen to show on.
                    inbox.offer(code, delay: 0.6)
                }
            }
            .onAppear {
                if before == nil { before = inbox.revision; typing = true }
            }
            // An imported account shows in the server's list behind this window.
            .onReceive(inbox.$revision) { revision in if let before, revision != before { dismiss() } }
        }
    }

    private var found: [TurnService] { TurnService.matching(query) }

    private func open(_ service: TurnService) {
        typing = false
        switch service {
        case .teams: finish(.teams)
        case .first: signIn = TurnSignIn(service: .first)
        case .second: if riskAccepted { signIn = TurnSignIn(service: .second) } else { warning = true }
        }
    }

    private func finish(_ choice: TurnChoice) {
        done(choice)
        dismiss()
    }
}

/// Signing in again from the server's list: the same page in a window of its own.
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
            let slot = try VKAccountStore.save(account, replacing: signIn.slot)
            AccountImportInbox.shared.changed()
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
            try store.save(binding, slot: slot)
            AccountImportInbox.shared.changed()
            done(.second(slot))
        } catch { self.error = error.localizedDescription }
    }
}

/// The same choice from the server's menu on the home screen: only what is there already, new accounts are added in the
/// server's settings.
struct TurnChoiceSheet: View {
    let profile: StoredProfile

    var body: some View {
        ChoiceSheet(title: Text("TURN аккаунт"), options: options.map { (Text(verbatim: $0.0), $0.1) },
                    chosen: TurnChoice.effective(profile)) { TurnChoice.set($0, for: profile) }
    }

    private var options: [(String, TurnChoice)] {
        var list: [(String, TurnChoice)] = []
        if profile.isGroup || !["teams", "vk", "max"].contains(TurnChoice.own(profile) ?? "") {
            list.append((String(localized: "Как в профиле"), .profile))
        }
        list.append((TurnService.teams.title, .teams))
        list += VKAccountStore.linked.map { ($0.title, .first($0.slot)) }
        list += MAXAccountStore.shared.linkedSlots.map { (MAXAccountStore.shared.title($0), .second($0)) }
        return list
    }
}
