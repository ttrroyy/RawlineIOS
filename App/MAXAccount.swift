import Foundation
import Security
import SwiftUI
import UIKit
import WebKit

/// MAX accounts (RawlineMobile's MaxAccount): the web client's token, the group the calls are made in, the
/// session's device and the client's user agent, in the Keychain. They come from the sign-in in a server's
/// settings (TurnAccountSection) or an imported accounts profile (AccountTransfer, docs/accounts-import.md);
/// profiles that run on MAX get it when the app connects.
@MainActor
final class MAXAccountStore: ObservableObject {
    static let shared = MAXAccountStore()

    struct Binding: Codable, Equatable {
        var token: String
        var group: String
        var device: String
        var userAgent: [String: String]
        /// Signed in here, not imported: its session stays on this device.
        var signedIn: Bool?
        /// The key of the file where the tunnel leaves a session the service renewed (MaxRenewal).
        var renewKey: String?
    }

    func title(_ slot: Int) -> String {
        TurnService.second.title + (linkedSlots.count > 1 ? " \(slot)" : "")
    }

    func detail(_ slot: Int) -> String { String(localized: "Группа \(bindings[slot]?.group ?? "")") }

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
        for slot in linkedSlots { adoptRenewed(slot) }
    }

    /// Goes on with the session a tunnel renewed since: the older token stops working sooner or later.
    private func adoptRenewed(_ slot: Int) {
        guard var binding = bindings[slot], let key = binding.renewKey,
              let data = try? Data(contentsOf: MaxRenewal.file(key: key, in: Self.renewals)),
              let next = MaxRenewal.token(data, key: key, continuing: binding.token), Self.validToken(next) else { return }
        binding.token = next
        // Refused by the Keychain, it is taken from the file again next time.
        Self.write(binding, Self.account(slot))
        bindings[slot] = binding
    }

    /// In the app group container: the tunnel writes there.
    private static var renewals: URL { AppGroup.directory("accounts") }

    private func dropRenewal(_ key: String?) {
        if let key { try? FileManager.default.removeItem(at: MaxRenewal.file(key: key, in: Self.renewals)) }
    }

    /// Files whose account is gone (removed while the Keychain or the file was not to be had). Only once every slot
    /// has been read: an account still locked away must not lose its session.
    func sweepRenewals() {
        guard (try? reload()) != nil else { return }
        let owned = Set(linkedSlots.compactMap { bindings[$0]?.renewKey }.map { MaxRenewal.file(key: $0, in: Self.renewals).lastPathComponent })
        for file in (try? FileManager.default.contentsOfDirectory(at: Self.renewals, includingPropertiesForKeys: nil)) ?? []
        where file.lastPathComponent.hasPrefix("renewed-") && !owned.contains(file.lastPathComponent) {
            try? FileManager.default.removeItem(at: file)
        }
    }

    private static func account(_ slot: Int) -> String { slot == 1 ? "max-account" : "max-account-max-\(slot)" }

    func save(_ binding: Binding, slot: Int) throws {
        let status = Self.write(binding, Self.account(slot))
        guard status == errSecSuccess else { throw VKError(KeychainItem.failure(status)) }
        let replaced = bindings[slot]?.renewKey
        bindings[slot] = binding
        if replaced != binding.renewKey { dropRenewal(replaced) }
    }

    /// Removes the slot's account; false (and it stays shown) when the Keychain refused.
    @discardableResult
    func unlink(slot: Int) -> Bool {
        guard Self.write(nil, Self.account(slot)) == errSecSuccess else { return false }
        dropRenewal(bindings[slot]?.renewKey)
        bindings[slot] = nil
        return true
    }

    /// The settings' "max_account" (rlios.MAXAccount) of a slot, or of the first bound one.
    func settingsValue(slot: Int? = nil) throws -> [String: Any] {
        try reload()
        let wanted = slot ?? linkedSlots.first
        if let slot {
            guard bindings[slot] != nil else { throw VKError("Аккаунт MAX профиля удалён: выберите другой в настройках сервера (TURN аккаунт)") }
        }
        guard let wanted, var chosen = bindings[wanted] else { throw VKError("Нет аккаунта MAX: добавьте его в настройках сервера (Изменить → Добавить TURN аккаунт)") }
        let key = chosen.renewKey ?? MaxRenewal.newKey()
        if chosen.renewKey == nil {
            chosen.renewKey = key
            try save(chosen, slot: wanted)
        }
        return ["token": chosen.token, "group": chosen.group, "device_id": chosen.device, "user_agent": chosen.userAgent,
                "renewal": ["path": MaxRenewal.file(key: key, in: Self.renewals).path, "key": key]]
    }

    static func validGroup(_ v: String) -> Bool { v.range(of: #"^-?[0-9]{1,64}$"#, options: .regularExpression) != nil }
    static func validToken(_ v: String) -> Bool { (32...4096).contains(v.count) && !v.contains(where: \.isWhitespace) }
    static func validDevice(_ v: String) -> Bool {
        (4...128).contains(v.count) && !v.contains(where: { $0.isWhitespace || $0 == "|" })
    }

    static func isMaxURL(_ url: URL?) -> Bool {
        guard let url, url.scheme?.lowercased() == "https", url.user == nil, url.port == nil || url.port == 443,
              let host = url.host?.lowercased() else { return false }
        return host == "max.ru" || host.hasSuffix(".max.ru")
    }

    /// The group in the page's address: /<id>, /chat/<id> or ?chat_id=<id>.
    static func groupID(_ url: URL?) -> String? {
        guard isMaxURL(url), let url else { return nil }
        let segments = url.path.split(separator: "/").map(String.init)
        let candidate = ["chat", "chats", "c"].contains(segments.first ?? "") ? segments.dropFirst().first : segments.first
        if let candidate, validGroup(candidate) { return candidate }
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        return items.first { ["chat_id", "chatId", "chat", "chat_id_str"].contains($0.name) && validGroup($0.value ?? "") }?.value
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

/// web.max.ru in a store of its own that goes with the window; every 1.5 s the page is read for the token, the group in
/// its address and the device of the session.
struct MAXWebView: UIViewRepresentable {
    @Binding var status: String?
    let finished: (MAXAccountStore.Binding) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = context.coordinator
        web.uiDelegate = context.coordinator
        web.load(URLRequest(url: URL(string: "https://web.max.ru")!))
        let status = $status
        DispatchQueue.main.async { status.wrappedValue = String(localized: "Войдите в аккаунт и откройте группу для звонков") }
        context.coordinator.start(web)
        return web
    }

    func updateUIView(_ web: WKWebView, context: Context) {}

    static func dismantleUIView(_ web: WKWebView, coordinator: Coordinator) { coordinator.stop() }

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        let parent: MAXWebView
        private var timer: Timer?
        private var done = false
        private var tokenSeen = false

        init(_ parent: MAXWebView) { self.parent = parent }

        func start(_ web: WKWebView) {
            timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self, weak web] _ in
                Task { @MainActor in if let web { self?.read(web) } }
            }
        }

        func stop() {
            timer?.invalidate()
            timer = nil
        }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            guard let url = action.request.url else { return .cancel }
            if url.absoluteString == "about:blank" || MAXAccountStore.isMaxURL(url) { return .allow }
            let host = url.host?.lowercased() ?? ""
            if url.scheme?.lowercased() == "https", host == "vk.com" || host.hasSuffix(".vk.com") || host == "vk.ru" || host.hasSuffix(".vk.ru") {
                return .allow
            }
            return .cancel
        }

        func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                     initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType) async -> WKPermissionDecision { .deny }

        private func read(_ web: WKWebView) {
            guard !done, MAXAccountStore.isMaxURL(web.url) else { return }
            web.evaluateJavaScript(Self.readPage) { [weak self] result, _ in
                Task { @MainActor in self?.handle(result as? [String: Any]) }
            }
        }

        private func handle(_ page: [String: Any]?) {
            guard !done, let page, let token = page["token"] as? String, MAXAccountStore.validToken(token),
                  let current = URL(string: page["url"] as? String ?? "") else { return }
            if !tokenSeen {
                tokenSeen = true
                parent.status = String(localized: "Вход выполнен. Откройте группу, в которой туннель будет создавать звонок.")
            }
            guard let group = MAXAccountStore.groupID(current), let device = page["device"] as? String,
                  MAXAccountStore.validDevice(device) else { return }
            done = true
            stop()
            let agent: [String: String] = [
                "deviceType": "WEB", "pushDeviceType": "WEBPUSH", "appVersion": "26.10.3", "deviceName": "iOS WebView",
                "osVersion": UIDevice.current.systemVersion, "headerUserAgent": page["agent"] as? String ?? "",
                "locale": page["locale"] as? String ?? "", "deviceLocale": page["locale"] as? String ?? "",
                "screen": page["screen"] as? String ?? "", "timezone": page["zone"] as? String ?? "",
            ]
            parent.status = nil
            parent.finished(MAXAccountStore.Binding(token: token, group: group, device: device, userAgent: agent, signedIn: true))
        }

        static let readPage = """
        (function() { try {
            var token = '';
            try { var raw = localStorage.getItem('__oneme_auth'); token = raw ? JSON.parse(raw).token : ''; } catch (e) {}
            var parse = function(value) { try { return JSON.parse(value); } catch (e) { return value; } };
            var fields = function(value) { return value ? [value.deviceId, value.device_id, value.deviceID, value.device && value.device.id] : []; };
            var candidates = [];
            try { candidates = candidates.concat(fields(parse(localStorage.getItem('__oneme_auth')))); } catch (e) {}
            ['__oneme_device_id', '__oneme_deviceId', 'oneme_device_id', 'deviceId', 'device_id', 'deviceID'].forEach(function(key) {
                var value = parse(localStorage.getItem(key)); candidates.push(value); candidates = candidates.concat(fields(value));
            });
            Object.keys(localStorage).forEach(function(key) { if (key.indexOf('__oneme_') === 0) candidates = candidates.concat(fields(parse(localStorage.getItem(key)))); });
            var device = candidates.find(function(value) { return typeof value === 'string' && /^[^\\s|]{4,128}$/.test(value); }) || '';
            return {url: location.href, token: typeof token === 'string' ? token : '', device: device,
                agent: navigator.userAgent, locale: navigator.language, screen: screen.width + 'x' + screen.height + ' ' + devicePixelRatio + 'x',
                zone: Intl.DateTimeFormat().resolvedOptions().timeZone};
        } catch (e) { return null; } })();
        """
    }
}
