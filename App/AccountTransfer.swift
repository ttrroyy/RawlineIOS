import Foundation
import SwiftUI
import UniformTypeIdentifiers

/// The accounts profile: VK and MAX accounts the user writes outside the app (docs/accounts-import.md)
/// and brings in from a file, the clipboard or the home screen's "+". It is the only way accounts get
/// into the app; every protocol that runs on an account uses its slots.
///
/// {"rawline_accounts": 1,
///  "vk":  [{"slot": 1, "token": "vk1.a…", "user": "123", "device_id": "…", "expires": 1767225600}],
///  "max": [{"slot": 1, "token": "…", "group": "-1234", "device_id": "…", "user_agent": {…}}]}
@MainActor
enum AccountTransfer {
    struct File: Codable {
        var rawline_accounts: Int?
        var vk: [VK]?
        var max: [MAX]?
    }

    struct VK: Codable {
        var slot: Int?
        var token: String
        var user: String?
        var device_id: String?
        /// Unix seconds; without it the token is kept a year (a long-lived token).
        var expires: Double?
    }

    struct MAX: Codable {
        var slot: Int?
        var token: String
        var group: String
        var device_id: String
        var user_agent: [String: String]?
    }

    /// Imports what the text holds; the summary says what went where.
    static func importText(_ text: String) throws -> String {
        guard let data = text.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let file = try? JSONDecoder().decode(File.self, from: data) else {
            throw VKError("Это не профиль аккаунтов Rawline: нужен JSON с полем \"rawline_accounts\" и списками \"vk\" и/или \"max\"")
        }
        var done: [String] = []
        for entry in file.vk ?? [] {
            let token = entry.token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard (16...4096).contains(token.count), !token.contains(where: \.isWhitespace) else {
                throw VKError("«Первый мессенджер Пашки»: токен пустой или с пробелами")
            }
            guard let slot = vkSlot(entry.slot) else { throw VKError("«Первый мессенджер Пашки»: нет свободного слота (их \(VKAccountStore.available.count))") }
            try VKAccountStore.slot(slot).importSession(token: token, user: entry.user ?? "", deviceID: entry.device_id,
                                                    expires: entry.expires.map { Date(timeIntervalSince1970: $0) })
            done.append("«Первый мессенджер Пашки» → слот \(slot)")
        }
        let max = MAXAccountStore.shared
        for entry in file.max ?? [] {
            guard MAXAccountStore.validToken(entry.token) else { throw VKError("«Мессенджер, который ловит даже на парковке»: неверный токен") }
            guard MAXAccountStore.validGroup(entry.group) else { throw VKError("«Мессенджер, который ловит даже на парковке»: группа - число, например -1234567") }
            guard MAXAccountStore.validDevice(entry.device_id) else { throw VKError("«Мессенджер, который ловит даже на парковке»: неверный device_id") }
            guard let slot = maxSlot(entry.slot) else { throw VKError("«Мессенджер, который ловит даже на парковке»: нет свободного слота") }
            var agent = entry.user_agent ?? [:]
            for (key, value) in ["deviceType": "WEB", "pushDeviceType": "WEBPUSH", "appVersion": "26.10.3",
                                 "deviceName": "iOS WebView", "osVersion": UIDevice.current.systemVersion,
                                 "locale": "ru", "deviceLocale": "ru", "timezone": TimeZone.current.identifier] where agent[key] == nil {
                agent[key] = value
            }
            try max.save(MAXAccountStore.Binding(token: entry.token, group: entry.group, device: entry.device_id, userAgent: agent), slot: slot)
            done.append("«Мессенджер, который ловит даже на парковке» → слот \(slot)")
        }
        guard !done.isEmpty else { throw VKError("В файле нет аккаунтов") }
        return done.joined(separator: ", ")
    }

    /// Every bound account in the import format (tokens included: the file is a key).
    static func exportText() -> String? {
        let vk = VKAccountStore.available.compactMap { n -> VK? in
            guard let s = VKAccountStore.slot(n).session else { return nil }
            return VK(slot: n, token: s.token, user: s.user, device_id: s.deviceID, expires: s.expires.timeIntervalSince1970)
        }
        let max = MAXAccountStore.shared.linkedSlots.compactMap { n -> MAX? in
            guard let b = MAXAccountStore.shared.bindings[n] else { return nil }
            return MAX(slot: n, token: b.token, group: b.group, device_id: b.device, user_agent: b.userAgent)
        }
        guard !vk.isEmpty || !max.isEmpty else { return nil }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? encoder.encode(File(rawline_accounts: 1, vk: vk.isEmpty ? nil : vk, max: max.isEmpty ? nil : max)))
            .map { String(decoding: $0, as: UTF8.self) }
    }

    private static func vkSlot(_ wanted: Int?) -> Int? {
        if let wanted, VKAccountStore.available.contains(wanted) { return wanted }
        return VKAccountStore.available.first { VKAccountStore.slot($0).session == nil }
    }

    private static func maxSlot(_ wanted: Int?) -> Int? {
        if let wanted, MAXAccountStore.slots.contains(wanted) { return wanted }
        return MAXAccountStore.shared.freeSlot
    }
}

/// Лаборатория аккаунтов → Импорт и экспорт.
struct AccountTransferSection: View {
    @Binding var refresh: Int
    @State private var importing = false
    @State private var result: String?
    @State private var sharing: ShareTarget?

    var body: some View {
        VStack(spacing: 12) {
            Button { importing = true } label: {
                MobileMenuRow(symbol: "square.and.arrow.down", title: "Импорт из файла", subtitle: "профиль аккаунтов «Первый мессенджер Пашки» и «Мессенджер, который ловит даже на парковке» (JSON)")
            }
            Button { run { try AccountTransfer.importText(UIPasteboard.general.string ?? "") } } label: {
                MobileMenuRow(symbol: "doc.on.clipboard", title: "Импорт из буфера обмена", subtitle: "тот же JSON, скопированный текстом")
            }
            Button {
                guard let text = AccountTransfer.exportText() else { result = "Нет привязанных аккаунтов"; return }
                let url = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-accounts.json")
                do { try text.write(to: url, atomically: true, encoding: .utf8); sharing = ShareTarget(url: url) }
                catch { result = error.localizedDescription }
            } label: {
                MobileMenuRow(symbol: "square.and.arrow.up", title: "Экспорт профиля аккаунтов", subtitle: "файл с токенами: храните как пароль")
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json, .plainText, .data]) { picked in
            guard case .success(let url) = picked else { return }
            run {
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                return try AccountTransfer.importText(String(contentsOf: url, encoding: .utf8))
            }
        }
        .alert("Аккаунты", isPresented: Binding(get: { result != nil }, set: { if !$0 { result = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(result ?? "") }
        .shareSheet($sharing)
    }

    private func run(_ work: () throws -> String) {
        do { result = "Импортировано: " + (try work()); refresh += 1 }
        catch { result = error.localizedDescription }
    }
}
