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

    static let first = "«Первый мессенджер Пашки»"
    static let second = "«Мессенджер, который ловит даже на парковке»"

    /// What an import would do, checked whole before anything is written: every entry valid, each with its
    /// slot, and which of them replace an account already there.
    struct Plan {
        var file: File
        var vkSlots: [Int] = []
        var maxSlots: [Int] = []
        /// "«…» → слот 1" for each account, in file order.
        var lines: [String] = []
        /// The same for the accounts that replace one already in their slot.
        var replacing: [String] = []
    }

    static func plan(_ text: String) throws -> Plan {
        guard let data = text.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let file = try? JSONDecoder().decode(File.self, from: data) else {
            throw VKError("Это не профиль аккаунтов Rawline. Соберите его заново: командой на странице сервиса в Safari или на офлайн-странице.")
        }
        guard (file.rawline_accounts ?? 1) == 1 else {
            throw VKError("Профиль аккаунтов сделан для более новой версии Rawline: обновите приложение")
        }
        // A slot that only could not be read is not free: the import would replace its account unannounced.
        for slot in VKAccountStore.available { try VKAccountStore.slot(slot).reload() }
        try MAXAccountStore.shared.reload()
        var plan = Plan(file: file)
        var taken = Set<Int>()
        for entry in file.vk ?? [] {
            let token = entry.token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard (16...4096).contains(token.count), !token.contains(where: \.isWhitespace) else {
                throw VKError("\(first): токен пустой или с пробелами")
            }
            let slot: Int
            if let wanted = entry.slot {
                guard VKAccountStore.available.contains(wanted) else { throw VKError("\(first): нет слота \(wanted) (их \(VKAccountStore.available.count))") }
                guard !taken.contains(wanted) else { throw VKError("\(first): два аккаунта в файле на слот \(wanted)") }
                slot = wanted
            } else {
                guard let free = VKAccountStore.available.first(where: { !taken.contains($0) && VKAccountStore.slot($0).session == nil }) else {
                    throw VKError("\(first): нет свободного слота (их \(VKAccountStore.available.count))")
                }
                slot = free
            }
            taken.insert(slot)
            plan.vkSlots.append(slot)
            let line = "\(first) → слот \(slot)"
            plan.lines.append(line)
            if VKAccountStore.slot(slot).session != nil { plan.replacing.append(line) }
        }
        taken = []
        let max = MAXAccountStore.shared
        for index in (plan.file.max ?? []).indices {
            plan.file.max![index].token = plan.file.max![index].token.trimmingCharacters(in: .whitespacesAndNewlines)
            let entry = plan.file.max![index]
            guard MAXAccountStore.validToken(entry.token) else { throw VKError("\(second): неверный токен") }
            guard MAXAccountStore.validGroup(entry.group) else { throw VKError("\(second): группа - число, например -1234567") }
            guard MAXAccountStore.validDevice(entry.device_id) else { throw VKError("\(second): неверный device_id") }
            let slot: Int
            if let wanted = entry.slot {
                guard MAXAccountStore.slots.contains(wanted) else { throw VKError("\(second): нет слота \(wanted) (их \(MAXAccountStore.slots.count))") }
                guard !taken.contains(wanted) else { throw VKError("\(second): два аккаунта в файле на слот \(wanted)") }
                slot = wanted
            } else {
                guard let free = MAXAccountStore.slots.first(where: { !taken.contains($0) && max.bindings[$0] == nil }) else {
                    throw VKError("\(second): нет свободного слота")
                }
                slot = free
            }
            taken.insert(slot)
            plan.maxSlots.append(slot)
            let line = "\(second) → слот \(slot)"
            plan.lines.append(line)
            if max.bindings[slot] != nil { plan.replacing.append(line) }
        }
        guard !plan.lines.isEmpty else { throw VKError("В файле нет аккаунтов") }
        return plan
    }

    /// Imports what the text holds, all or nothing: when the Keychain refuses an account, the ones written
    /// before it are put back as they were. The summary says what went where.
    static func importText(_ text: String) throws -> String {
        let plan = try plan(text)
        let oldVK = plan.vkSlots.map { ($0, VKAccountStore.slot($0).session) }
        let oldMAX = plan.maxSlots.map { ($0, MAXAccountStore.shared.bindings[$0]) }
        do {
            try write(plan)
        } catch {
            for (slot, session) in oldVK { VKAccountStore.slot(slot).restore(session) }
            for (slot, binding) in oldMAX {
                if let binding { try? MAXAccountStore.shared.save(binding, slot: slot) } else { MAXAccountStore.shared.unlink(slot: slot) }
            }
            throw error
        }
        return plan.lines.joined(separator: ", ")
    }

    private static func write(_ plan: Plan) throws {
        for (entry, slot) in zip(plan.file.vk ?? [], plan.vkSlots) {
            try VKAccountStore.slot(slot).importSession(token: entry.token.trimmingCharacters(in: .whitespacesAndNewlines),
                                                        user: entry.user ?? "", deviceID: entry.device_id,
                                                        expires: entry.expires.map { Date(timeIntervalSince1970: $0) })
        }
        let max = MAXAccountStore.shared
        for (entry, slot) in zip(plan.file.max ?? [], plan.maxSlots) {
            var agent = entry.user_agent ?? [:]
            for (key, value) in ["deviceType": "WEB", "pushDeviceType": "WEBPUSH", "appVersion": "26.10.3",
                                 "deviceName": "iOS WebView", "osVersion": UIDevice.current.systemVersion,
                                 "locale": "ru", "deviceLocale": "ru", "timezone": TimeZone.current.identifier] where agent[key] == nil {
                agent[key] = value
            }
            try max.save(MAXAccountStore.Binding(token: entry.token, group: entry.group, device: entry.device_id, userAgent: agent), slot: slot)
        }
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
}

/// Лаборатория аккаунтов → Импорт и экспорт.
struct AccountTransferSection: View {
    @Binding var refresh: Int
    @ObservedObject private var inbox = AccountImportInbox.shared
    @State private var importing = false
    @State private var scanning = false
    @State private var result: String?
    @State private var sharing: ShareTarget?

    var body: some View {
        VStack(spacing: 12) {
            // The system paste button: no "allow paste" question, and the text is read only on this tap.
            HStack(spacing: 10) {
                MobileMenuRow(symbol: "doc.on.clipboard", title: "Вставить профиль", subtitle: "скопированный JSON профиля аккаунтов", chevron: false)
                PasteButton(payloadType: String.self) { strings in
                    guard let text = strings.first else { return }
                    Task { @MainActor in inbox.offer(text, fromClipboard: true) }
                }
                .labelStyle(.iconOnly)
                .buttonBorderShape(.capsule)
            }
            Button { scanning = true } label: {
                MobileMenuRow(symbol: "qrcode.viewfinder", title: "Сканировать QR", subtitle: "профиль, показанный QR-кодом на другом устройстве")
            }
            Button { importing = true } label: {
                MobileMenuRow(symbol: "square.and.arrow.down", title: "Импорт из файла", subtitle: "профиль аккаунтов «Первый мессенджер Пашки» и «Мессенджер, который ловит даже на парковке»")
            }
            Button {
                guard let text = AccountTransfer.exportText() else { result = "Нет привязанных аккаунтов"; return }
                let url = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-accounts.rwlaccounts")
                do { try Data(text.utf8).write(to: url, options: [.atomic, .completeFileProtection]); sharing = ShareTarget(url: url) }
                catch { result = error.localizedDescription }
            } label: {
                MobileMenuRow(symbol: "square.and.arrow.up", title: "Экспорт профиля аккаунтов", subtitle: "файл с токенами: храните как пароль")
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.rawlineAccounts, .json, .plainText, .data]) { picked in
            guard case .success(let url) = picked else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            do { inbox.offer(try TransferFile.text(url, limit: 1 << 20), delay: 0.4) }
            catch { result = error.localizedDescription }
        }
        .sheet(isPresented: $scanning) {
            QRScannerView { code in
                scanning = false
                // After the camera's sheet is gone, so the question has a screen to show on.
                inbox.offer(code, delay: 0.6)
            }
        }
        .onReceive(inbox.$revision) { _ in refresh += 1 }
        .alert("Аккаунты", isPresented: Binding(get: { result != nil }, set: { if !$0 { result = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(result ?? "") }
        .shareSheet($sharing)
    }
}
