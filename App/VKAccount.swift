import Foundation
import Security
import SwiftUI

/// A VK account in one of the account lab's nine slots: the calls token and the device id, in the
/// Keychain. Accounts come only from an accounts profile the user writes outside the app and imports
/// (AccountTransfer, docs/accounts-import.md); MRTT, qWDTT, CSQTT, WDTT Plus and FreeTurn profiles that
/// run on an account get its token when the app connects.
@MainActor
final class VKAccountStore: ObservableObject {
    static let slots = 9
    static let shared = VKAccountStore(slot: 1)
    private static var stores: [Int: VKAccountStore] = [1: shared]

    static func slot(_ n: Int) -> VKAccountStore {
        if let store = stores[n] { return store }
        let store = VKAccountStore(slot: n)
        stores[n] = store
        return store
    }

    static var available: [Int] { Array(1...slots) }

    static var linked: [VKAccountStore] { available.map(slot).filter { $0.session != nil } }

    let slot: Int
    private let account: String

    init(slot: Int) {
        self.slot = slot
        account = slot == 1 ? "vk-account" : "vk-account-\(slot)"
        session = Self.read(account)
    }

    var title: String {
        guard let session else { return "Слот \(slot)" }
        return session.user.isEmpty ? "«Первый мессенджер Пашки», слот \(slot)" : "«Первый мессенджер Пашки» ID \(session.user)"
    }

    struct Session: Codable {
        var token: String
        var expires: Date
        var user: String
        var deviceID: String
    }

    @Published private(set) var session: Session?

    /// Reads the slot again when it looks empty: iOS keeps the Keychain closed until the first unlock after a
    /// restart, and the app may have been started before it. Throws when the slot still cannot be read.
    func reload() throws {
        guard session == nil else { return }
        let status = KeychainItem.read(account).1
        guard status != errSecItemNotFound else { return }
        guard status == errSecSuccess else { throw VKError(String(localized: "Не удалось прочитать аккаунты: хранилище ключей iOS не ответило. Разблокируйте устройство и попробуйте ещё раз.")) }
        if let saved = Self.read(account) { session = saved }
    }

    /// A token from an imported accounts profile; without a lifetime it is kept a year (a long-lived token).
    func importSession(token: String, user: String, deviceID: String?, expires: Date?) throws {
        let device = deviceID.flatMap { $0.isEmpty ? nil : $0 } ?? session?.deviceID ?? UUID().uuidString.lowercased()
        let next = Session(token: token, expires: expires ?? Date().addingTimeInterval(365 * 86400), user: user, deviceID: device)
        let status = Self.write(next, account)
        guard status == errSecSuccess else { throw VKError(KeychainItem.failure(status)) }
        session = next
    }

    /// Puts back what an import that failed half way had replaced.
    func restore(_ previous: Session?) {
        if Self.write(previous, account) == errSecSuccess { session = previous }
    }

    /// Removes the account; false (and the account stays shown) when the Keychain refused, so it does not
    /// come back after a restart unannounced.
    @discardableResult
    func unlink() -> Bool {
        guard Self.write(nil, account) == errSecSuccess else { return false }
        session = nil
        return true
    }

    /// The token for a launch, while it lasts.
    func freshAccount() throws -> [String: String] {
        try reload()
        guard let current = session else { throw VKError(Self.missing) }
        guard current.expires > Date() else {
            throw VKError("Токен «Первый мессенджер Пашки» истёк: импортируйте новый профиль аккаунтов (Настройки → Лаборатория аккаунтов)")
        }
        return ["token": current.token, "device_id": current.deviceID]
    }

    static let missing = "Нет аккаунта «Первый мессенджер Пашки»: импортируйте профиль аккаунтов (Настройки → Лаборатория аккаунтов)"

    private static func read(_ account: String) -> Session? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                    kSecReturnData as String: true]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Session.self, from: data)
    }

    @discardableResult
    private static func write(_ session: Session?, _ account: String) -> OSStatus {
        guard let session else { return KeychainItem.store(nil, account: account) }
        // A value that does not encode is a failed save, never a removal.
        guard let data = try? JSONEncoder().encode(session) else { return errSecParam }
        return KeychainItem.store(data, account: account)
    }
}

struct VKError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// Лаборатория аккаунтов → Аккаунты VK: the imported accounts.
struct VKAccountsView: View {
    @State private var refresh = 0

    var body: some View {
        Form {
            Section {
                let linked = VKAccountStore.linked
                if linked.isEmpty {
                    Text("Аккаунтов нет").foregroundStyle(.secondary)
                }
                ForEach(linked, id: \.slot) { store in
                    if let session = store.session {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Слот \(store.slot): \(store.title)")
                            Text(session.expires > Date() ? "токен до \(session.expires.formatted(date: .abbreviated, time: .shortened))" : "токен истёк")
                                .font(.footnote).foregroundStyle(session.expires > Date() ? Color.secondary : Color.red)
                        }
                        .swipeActions {
                            Button("Удалить", role: .destructive) { AccountImportInbox.shared.removed(store.unlink()); refresh += 1 }
                        }
                    }
                }
            } footer: {
                Text("До девяти аккаунтов. Добавляются импортом профиля аккаунтов. Профиль работает на первом аккаунте, если в его меню не выбран другой. Чтобы удалить аккаунт, смахните его влево.")
            }
        }
        .mobileForm()
        .navigationTitle("Аккаунты «Первый мессенджер Пашки»")
        .id(refresh)
    }
}

/// The account a profile runs on: a slot chosen in the profile's menu, else the first one (AccountLab).
enum VKAccountChoice {
    private static let key = "vk-account-choice"

    static func slot(for profile: StoredProfile) -> Int? {
        (UserDefaults.standard.dictionary(forKey: key)?[choiceKey(profile)] as? Int)
    }

    static func set(_ slot: Int?, for profile: StoredProfile) {
        var all = UserDefaults.standard.dictionary(forKey: key) ?? [:]
        all[choiceKey(profile)] = slot
        UserDefaults.standard.set(all, forKey: key)
    }

    /// VK Teams guest calls instead of an account or hashes (slot 0); MRTT, qWDTT, WDTT Plus and FreeTurn.
    static func teams(for profile: StoredProfile) -> Bool { slot(for: profile) == 0 }

    static let teamsTypes: Set<String> = ["mrtt", "qwdtt", "wdttplus", "freeturn", "csqtt"]

    /// By link, so a subscription update keeps the choice.
    private static func choiceKey(_ profile: StoredProfile) -> String { profile.link ?? profile.id.uuidString }

    @MainActor
    static func account(for profile: StoredProfile) async throws -> [String: String] {
        if let n = slot(for: profile), n > 0 {
            let store = VKAccountStore.slot(n)
            guard store.session != nil else { throw VKError("Аккаунт «Первый мессенджер Пашки» профиля удалён: выберите другой в меню профиля") }
            return try store.freshAccount()
        }
        guard let first = VKAccountStore.linked.first else { throw VKError(VKAccountStore.missing) }
        return try first.freshAccount()
    }
}
