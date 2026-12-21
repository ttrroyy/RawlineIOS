import Foundation
import Security
import SwiftUI
import UIKit

/// MAX accounts (RawlineMobile's MaxAccount): the web client's token, the group the calls are made in, the
/// session's device and the client's user agent, in the Keychain. They come only from an accounts profile
/// the user writes outside the app and imports (AccountTransfer, docs/accounts-import.md); MRTT profiles
/// that run on MAX get it when the app connects.
@MainActor
final class MAXAccountStore: ObservableObject {
    static let shared = MAXAccountStore()

    struct Binding: Codable, Equatable {
        var token: String
        var group: String
        var device: String
        var userAgent: [String: String]
    }

    /// Nine slots as RawlineMobile's AccountLab.maxSlots ("max", "max-2".."max-9"); slot 1 keeps the old item.
    static let slots = Array(1...9)
    @Published private(set) var bindings: [Int: Binding] = [:]

    /// The first bound account (what a profile without its own choice runs on).
    var binding: Binding? { Self.slots.lazy.compactMap { self.bindings[$0] }.first }
    var linkedSlots: [Int] { Self.slots.filter { bindings[$0] != nil } }
    var freeSlot: Int? { Self.slots.first { bindings[$0] == nil } }

    init() {
        for slot in Self.slots { bindings[slot] = Self.read(Self.account(slot)) }
    }

    /// VKAccountStore.reload for every slot.
    func reload() throws {
        for slot in Self.slots where bindings[slot] == nil {
            let status = KeychainItem.read(Self.account(slot)).1
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else { throw VKError(String(localized: "Не удалось прочитать аккаунты: хранилище ключей iOS не ответило. Разблокируйте устройство и попробуйте ещё раз.")) }
            if let saved = Self.read(Self.account(slot)) { bindings[slot] = saved }
        }
    }

    private static func account(_ slot: Int) -> String { slot == 1 ? "max-account" : "max-account-max-\(slot)" }

    func save(_ binding: Binding, slot: Int) throws {
        let status = Self.write(binding, Self.account(slot))
        guard status == errSecSuccess else { throw VKError(KeychainItem.failure(status)) }
        bindings[slot] = binding
    }

    /// Removes the slot's account; false (and it stays shown) when the Keychain refused.
    @discardableResult
    func unlink(slot: Int) -> Bool {
        guard Self.write(nil, Self.account(slot)) == errSecSuccess else { return false }
        bindings[slot] = nil
        return true
    }

    /// The settings' "max_account" (rlios.MAXAccount) of a slot, or of the first bound one.
    func settingsValue(slot: Int? = nil) throws -> [String: Any] {
        try reload()
        let chosen: Binding?
        if let slot {
            guard let b = bindings[slot] else { throw VKError("Аккаунт «Мессенджер, который ловит даже на парковке» профиля удалён: выберите другой в меню профиля") }
            chosen = b
        } else {
            chosen = binding
        }
        guard let chosen else { throw VKError("Нет аккаунта «Мессенджер, который ловит даже на парковке»: импортируйте профиль аккаунтов (Настройки → Лаборатория аккаунтов)") }
        return ["token": chosen.token, "group": chosen.group, "device_id": chosen.device, "user_agent": chosen.userAgent]
    }

    static func validGroup(_ v: String) -> Bool { v.range(of: #"^-?[0-9]{1,64}$"#, options: .regularExpression) != nil }
    static func validToken(_ v: String) -> Bool { (32...4096).contains(v.count) && !v.contains(where: \.isWhitespace) }
    static func validDevice(_ v: String) -> Bool {
        (4...128).contains(v.count) && !v.contains(where: { $0.isWhitespace || $0 == "|" })
    }

    private static func read(_ account: String) -> Binding? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                    kSecReturnData as String: true]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Binding.self, from: data)
    }

    @discardableResult
    private static func write(_ binding: Binding?, _ account: String) -> OSStatus {
        guard let binding else { return KeychainItem.store(nil, account: account) }
        // A value that does not encode is a failed save, never a removal.
        guard let data = try? JSONEncoder().encode(binding) else { return errSecParam }
        return KeychainItem.store(data, account: account)
    }
}

/// Лаборатория аккаунтов → Аккаунты MAX: the imported accounts.
struct MAXAccountView: View {
    @ObservedObject private var account = MAXAccountStore.shared

    var body: some View {
        Form {
            Section {
                if account.linkedSlots.isEmpty {
                    Text("Аккаунтов нет").foregroundStyle(.secondary)
                }
                ForEach(account.linkedSlots, id: \.self) { slot in
                    if let binding = account.bindings[slot] {
                        Text("«Мессенджер, который ловит даже на парковке» \(slot): группа \(binding.group)")
                            .swipeActions {
                                Button("Удалить", role: .destructive) { AccountImportInbox.shared.removed(account.unlink(slot: slot)) }
                            }
                    }
                }
            } footer: {
                Text("До девяти аккаунтов. Добавляются импортом профиля аккаунтов. Профиль MRTT работает на первом аккаунте, если в его меню не выбран другой. Транспорт «Мессенджер, который ловит даже на парковке» работает через личный аккаунт неофициальными методами веб-клиента и может привести к его ограничению: используйте второстепенный. Чтобы удалить аккаунт, смахните его влево.")
            }
        }
        .mobileForm()
        .navigationTitle("Аккаунты «Мессенджер, который ловит даже на парковке»")
    }
}

/// The MAX account a profile runs on: a slot chosen in its menu, else the first bound one (AccountLab).
enum MAXAccountChoice {
    private static let key = "max-account-choice"

    static func slot(for profile: StoredProfile) -> Int? {
        UserDefaults.standard.dictionary(forKey: key)?[profile.link ?? profile.id.uuidString] as? Int
    }

    static func set(_ slot: Int?, for profile: StoredProfile) {
        var all = UserDefaults.standard.dictionary(forKey: key) ?? [:]
        all[profile.link ?? profile.id.uuidString] = slot
        UserDefaults.standard.set(all, forKey: key)
    }
}
