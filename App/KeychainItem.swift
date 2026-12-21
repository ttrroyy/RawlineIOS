import Foundation
import Security

/// One generic-password item of this app, on this device only. A save updates the item in place, so a
/// failed write leaves the saved value as it was (deleting first and adding after lost it when the add
/// failed), and says what went wrong.
enum KeychainItem {
    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account]
    }

    /// Saves data under account, or removes the item for nil; errSecSuccess when done.
    @discardableResult
    static func store(_ data: Data?, account: String) -> OSStatus {
        guard let data else {
            let status = SecItemDelete(query(account) as CFDictionary)
            return status == errSecItemNotFound ? errSecSuccess : status
        }
        let attributes: [String: Any] = [kSecValueData as String: data,
                                         kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        var status = SecItemUpdate(query(account) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var add = query(account)
            add.merge(attributes) { $1 }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        return status
    }

    /// The item's data (nil when there is none) and the status: errSecSuccess or errSecItemNotFound when it was read.
    static func read(_ account: String) -> (Data?, OSStatus) {
        var search = query(account)
        search[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &item)
        return (item as? Data, status)
    }

    /// The words for a failed save, with its code.
    static func failure(_ status: OSStatus) -> String {
        let reason = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return String(localized: "Не удалось сохранить в Keychain: \(reason)")
    }
}
