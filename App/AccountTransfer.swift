import Foundation
import RawlineCore
import SwiftUI
import UniformTypeIdentifiers

/// Interoperable encrypted transfer of VK and MAX account bindings across Desktop, Android, and iOS.
@MainActor
enum AccountTransfer {
    static let essentialVKCookies: Set<String> = [
        "remixsid", "remixnsid", "remixdsid", "remixstid", "remixstlid", "remixlang", "remixdmgr", "remixuac",
    ]

    static func exportPayload(choice: TurnChoice?, password: String) throws -> String {
        var accounts: [[String: Any]] = []
        let vkSlots: [Int]
        let maxSlots: [Int]
        switch choice {
        case .first(let s): (vkSlots, maxSlots) = ([s], [])
        case .second(let s): (vkSlots, maxSlots) = ([], [s])
        default: (vkSlots, maxSlots) = (VKAccountStore.linked.map(\.slot), MAXAccountStore.shared.linkedSlots)
        }
        for slot in vkSlots {
            guard let s = VKAccountStore.slot(slot).session else { continue }
            var item: [String: Any] = ["provider": "vk", "token": s.token, "user": s.user, "device_id": s.deviceID,
                                       "expires": Int64(s.expires.timeIntervalSince1970)]
            if let name = s.name, !name.isEmpty { item["name"] = name }
            if let agent = s.agent, !agent.isEmpty { item["user_agent"] = agent }
            if let lasting = s.lasting, !lasting.isEmpty { item["long_token"] = lasting }
            if let cookies = s.cookies {
                let filtered = cookies.filter { essentialVKCookies.contains($0.name) }.map { c -> [String: Any] in
                    ["name": c.name, "value": c.value, "domain": c.domain, "path": c.path, "secure": c.secure, "http_only": true]
                }
                if !filtered.isEmpty { item["cookies"] = filtered }
            }
            accounts.append(item)
        }
        for slot in maxSlots {
            guard let b = MAXAccountStore.shared.bindings[slot] else { continue }
            var item: [String: Any] = ["provider": "max", "token": b.token, "group": b.group, "device_id": b.device]
            if !b.userAgent.isEmpty { item["max_ua"] = b.userAgent }
            accounts.append(item)
        }
        guard !accounts.isEmpty else { throw VKError(String(localized: "Нет привязанных аккаунтов для экспорта")) }
        let data = try JSONSerialization.data(withJSONObject: ["v": 1, "accounts": accounts])
        let json = String(decoding: data, as: UTF8.self)
        var err: NSError?
        let payload = RliosEncryptAccountTransfer(json, password, &err)
        if let err { throw err }
        return payload
    }

    static func importPayload(_ payload: String, password: String) throws -> Int {
        var err: NSError?
        let json = RliosDecryptAccountTransfer(payload, password, &err)
        if let err { throw err }
        guard let root = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let list = root["accounts"] as? [[String: Any]] else {
            throw VKError(String(localized: "Повреждённый пакет привязки"))
        }
        var count = 0
        for acc in list {
            let provider = acc["provider"] as? String ?? ""
            if provider == "vk" {
                let token = acc["token"] as? String ?? ""
                let lasting = acc["long_token"] as? String
                let rawCookies = acc["cookies"] as? [[String: Any]] ?? []
                if token.isEmpty && (lasting ?? "").isEmpty && rawCookies.isEmpty { continue }
                let cookies = rawCookies.compactMap { c -> VKWebSession.Cookie? in
                    guard let name = c["name"] as? String, let value = c["value"] as? String, !name.isEmpty else { return nil }
                    let domain = (c["domain"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? ".vk.com"
                    let path = (c["path"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "/"
                    return VKWebSession.Cookie(name: name, value: value, domain: domain, path: path, secure: c["secure"] as? Bool ?? true)
                }
                let account = VKWebSession.Account(
                    token: token,
                    user: acc["user"] as? String ?? "",
                    name: acc["name"] as? String ?? "",
                    cookies: cookies,
                    agent: acc["user_agent"] as? String ?? "",
                    lasting: lasting
                )
                _ = try TurnAccounts.binding("vk") { try VKAccountStore.save(account, replacing: nil) }
                count += 1
            } else if provider == "max" {
                let token = acc["token"] as? String ?? ""
                let group = acc["group"] as? String ?? ""
                if token.isEmpty || group.isEmpty { continue }
                let device = acc["device_id"] as? String ?? ""
                let ua = acc["max_ua"] as? [String: String] ?? [:]
                let store = MAXAccountStore.shared
                try store.reload()
                let same = MAXAccountStore.slots.first { store.bindings[$0]?.group == group }
                guard let slot = same ?? store.freeSlot else {
                    throw VKError(String(localized: "Нет свободного слота MAX (максимум 9)"))
                }
                let binding = MAXAccountStore.Binding(token: token, group: group, device: device, userAgent: ua)
                _ = try TurnAccounts.binding("max") { try store.save(binding, slot: slot); return slot }
                count += 1
            }
        }
        guard count > 0 else { throw VKError(String(localized: "В пакете не найдено ни одного корректного аккаунта")) }
        AccountEvents.shared.changed()
        return count
    }
}

struct AccountTransferDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText, .data] }
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws {
        text = configuration.file.regularFileContents.map { String(decoding: $0, as: UTF8.self) } ?? ""
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}
