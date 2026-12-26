import Foundation
import RawlineCore
import UIKit

/// The diagnostics report (RawlineMobile's CoreDiagnostics export): versions, the device, the settings without
/// secrets, which kinds of servers are saved and the tunnel log, with addresses, keys and links masked. Only shared
/// when the user sends it on.
enum Diagnostics {
    static func export() -> URL? {
        let log = (try? String(contentsOf: AppGroup.tunnelLogFile, encoding: .utf8)) ?? ""
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-ios-diagnostics.txt")
        do {
            try report(log: mask(String(log.suffix(400_000)))).write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }

    /// A DNS server address without what may identify the user (a DoH path, user info, a query).
    static func hiddenDNS(_ address: String) -> String {
        guard let url = URL(string: address), let scheme = url.scheme, let host = url.host else { return address }
        let hidden = !["", "/", "/dns-query", "/resolve"].contains(url.path) || url.user != nil || url.query != nil
        return hidden ? "\(scheme)://\(host)/[hidden]" : address
    }

    /// The header of the report (versions, device, settings without secrets, kinds of servers) and the log given.
    static func report(log: String) -> String {
        var lines: [String] = []
        let info = Bundle.main.infoDictionary ?? [:]
        lines.append("Rawline iOS \(info["CFBundleShortVersionString"] as? String ?? "?") (\(info["CFBundleVersion"] as? String ?? "?"))")
        lines.append("Core \(RliosCoreVersion()), \(RliosGoVersion())")
        lines.append("Native transports: \(RliosLinkedCarriers())")
        lines.append("Device: \(UIDevice.current.model), iOS \(UIDevice.current.systemVersion)")
        lines.append("Memory: \(ProcessInfo.processInfo.physicalMemory / 1_048_576) MB")
        var settings = VPNSettings.load()
        settings.apiSecret = "[hidden]"
        // The LAN proxy's login and a DNS server address with a token in its path or user part stay private.
        if !settings.lanUser.isEmpty { settings.lanUser = "[hidden]" }
        if !settings.lanPass.isEmpty { settings.lanPass = "[hidden]" }
        settings.remoteDNS = hiddenDNS(settings.remoteDNS)
        settings.directDNS = hiddenDNS(settings.directDNS)
        settings.ruleSets = settings.ruleSets.map { RuleSet(name: $0.name, url: "[url]", action: $0.action) }
        lines.append("Settings: " + settings.json)
        let db = ProfileDatabase.load()
        let kinds = Dictionary(grouping: db.profiles, by: \.type).map { "\($0.key)×\($0.value.count)" }.sorted()
        lines.append("Profiles: \(db.profiles.count) [\(kinds.joined(separator: ", "))], subscriptions: \(db.subscriptions.count)")
        if let selected = db.profiles.first(where: { $0.id == db.selected }) {
            lines.append("Selected: \(selected.type), supported \(selected.supported)" + (selected.note.map { ", \($0)" } ?? ""))
        }
        let pingErrors = URLTestCallback.errors()
        if !pingErrors.isEmpty {
            lines.append("")
            lines.append("--- ping errors ---")
            lines.append(mask(pingErrors.joined(separator: "\n")))
        }
        lines.append("")
        lines.append("--- tunnel log ---")
        lines.append(log)
        return lines.joined(separator: "\n")
    }

    /// Hides IP addresses (but keeps loopback), share links and long base64 or hex keys.
    static func mask(_ text: String, destinations: Bool = false) -> String {
        var out = text.replacingOccurrences(of: "\u{1B}\\[[0-9;]*m", with: "", options: .regularExpression)
        var rules: [(String, String)] = [
            (#"[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s"']+"#, "[link]"),
            (#"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b"#, "[ip]"),
            // IPv6: five groups or more, or a "::"; a clock's 12:34:56 stays.
            (#"(?<![\w:.])(?!::1\b)(?:(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}(?::[0-9a-fA-F]{1,4}){1,6})(?![\w:])"#, "[ip]"),
            // Secrets by their name, however short, and tokens in parts ("vk1.a.…", JWT).
            (#"(?i)\b(password|passwd|pwd|pass|token|secret|cookie|private_?key)(["']?\s*=\s*["']?|["']\s*:\s*["'])[^\s"'&,;}]+"#, "$1$2[hidden]"),
            (#"\b(?:vk[0-9]\.[a-z]\.|eyJ[A-Za-z0-9_-]*\.)[A-Za-z0-9._-]+"#, "[key]"),
            (#"\b[A-Za-z0-9+/_-]{32,}={0,2}"#, "[key]"),
        ]
        // "Hide destinations": the domains connections went to as well.
        if destinations { rules.append((#"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"#, "[host]")) }
        for (pattern, replacement) in rules {
            out = out.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
        }
        return out
    }
}
