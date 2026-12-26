import Foundation
import SQLite3
import SwiftUI
import UIKit
import RawlineCore

/// Backups: this app's own JSON copy (profiles, subscriptions, settings) and restoring the profiles and
/// subscriptions of a Rawline desktop or RawlineMobile `.rwlbackup` (its SQLite database, read here with the
/// system SQLite; each profile's outbound JSON goes through the same Go parser as an imported link).
struct IOSBackup: Codable {
    var format = "rawline-ios-backup"
    var version = 1
    var created = Date()
    var database: ProfileDatabase
    var settings: VPNSettings
    /// The route profiles (absent in backups made before them).
    var routeProfiles: [RouteProfileModel]?
    var currentRoute: UUID?
}

extension ProfileStore {
    /// Writes a backup file to the temporary folder for the share sheet.
    func exportBackup() -> URL? {
        let backup = IOSBackup(database: db, settings: settings, routeProfiles: RouteProfileStore.shared.profiles,
                               currentRoute: RouteProfileStore.shared.currentID)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-ios-\(Self.backupStamp()).json")
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            try encoder.encode(backup).write(to: url, options: [.atomic, .completeFileProtection])
            return url
        } catch {
            message = error.localizedDescription
            return nil
        }
    }

    /// Writes a `.rwlbackup` that Rawline on Android and the desktop restore: the desktop schema's database with
    /// the profiles (sing-box outbounds; native transports in their RawlineMobile JSON) and subscriptions as groups.
    func exportRwlBackup() -> URL? {
        let temp = FileManager.default.temporaryDirectory
        let dbURL = temp.appendingPathComponent(UUID().uuidString + ".db")
        defer { try? FileManager.default.removeItem(at: dbURL) }
        var sqlite: OpaquePointer?
        guard sqlite3_open_v2(dbURL.path, &sqlite, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK else {
            sqlite3_close(sqlite)
            message = String(localized: "Не удалось создать базу резервной копии")
            return nil
        }
        var failed = false
        func exec(_ sql: String, _ values: [Any?] = []) {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(sqlite, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { failed = true; return }
            defer { sqlite3_finalize(stmt) }
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
            for (i, value) in values.enumerated() {
                let index = Int32(i + 1)
                switch value {
                case let v as Int64: sqlite3_bind_int64(stmt, index, v)
                case let v as Int: sqlite3_bind_int64(stmt, index, Int64(v))
                case let v as String: sqlite3_bind_text(stmt, index, v, -1, transient)
                default: sqlite3_bind_null(stmt, index)
                }
            }
            if sqlite3_step(stmt) != SQLITE_DONE { failed = true }
        }
        exec("PRAGMA journal_mode=DELETE")
        failed = false
        for ddl in RwlSchema.ddl { exec(ddl) }
        exec("BEGIN")
        // Group 1 holds the profiles added by hand; each subscription is a group with its URL.
        var groups: [(id: Int64, name: String, url: String?, members: [Int64])] = [(1, "Default", nil, [])]
        var groupBySub: [String: Int] = [:]
        for sub in db.subscriptions {
            groupBySub[sub.id.uuidString] = groups.count
            groups.append((Int64(groups.count + 1), sub.name, sub.url, []))
        }
        var nextProfile: Int64 = 0
        var remember: Int64 = -1919
        for profile in db.profiles where !profile.isGroup {
            let outbound = RliosBackupOutbound(profile.json)
            if outbound.isEmpty { continue }
            nextProfile += 1
            let slot = profile.group.flatMap { groupBySub[$0] } ?? 0
            groups[slot].members.append(nextProfile)
            if profile.id == db.selected { remember = nextProfile }
            exec("INSERT INTO profiles (id, type, name, gid, outbound_json) VALUES (?, ?, ?, ?, ?)",
                 [nextProfile, profile.type, profile.name, groups[slot].id, outbound])
        }
        for (order, group) in groups.enumerated() {
            let members = "[" + group.members.map(String.init).joined(separator: ",") + "]"
            exec("INSERT INTO groups (id, name, url, profiles_json) VALUES (?, ?, ?, ?)", [group.id, group.name, group.url, members])
            exec("INSERT INTO groups_order (group_id, display_order) VALUES (?, ?)", [group.id, Int64(order)])
        }
        exec("INSERT INTO entity_ids (profile_last_id, group_last_id, route_profile_last_id, otp_profile_last_id) VALUES (?, ?, 0, 0)",
             [nextProfile, Int64(groups.count)])
        exec("INSERT INTO settings (key, value) VALUES ('current_group', '1')")
        exec("INSERT INTO settings (key, value) VALUES ('remember_id', ?)", [String(remember)])
        exec("COMMIT")
        sqlite3_close(sqlite)
        if failed {
            message = String(localized: "Не удалось создать базу резервной копии")
            return nil
        }
        let url = temp.appendingPathComponent("rawline-ios-\(Self.backupStamp()).rwlbackup")
        var error: NSError?
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
        if !RliosWriteBackup(dbURL.path, url.path, UIDevice.current.identifierForVendor?.uuidString ?? "", UIDevice.current.name,
                             version, true, false, &error) {
            message = error?.localizedDescription
            try? FileManager.default.removeItem(at: url)
            return nil
        }
        // As the JSON copy: servers' keys are unreadable while the device is locked.
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
        return url
    }

    /// The date and time for a copy's name: a second one of the same day does not replace the first on the server.
    private static func backupStamp() -> String {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.dateFormat = "yyyyMMdd-HHmmss"
        return format.string(from: Date())
    }

    /// What a server is, whatever the order its JSON was written in.
    private nonisolated static func identity(_ profile: StoredProfile) -> String {
        let object = try? JSONSerialization.jsonObject(with: Data(profile.json.utf8))
        let json = object.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: .sortedKeys) }
        return [profile.name, profile.group ?? "", json.map { String(decoding: $0, as: UTF8.self) } ?? profile.json].joined(separator: "\n")
    }

    /// A file from the importer: a backup is restored, anything else is imported as text. Returns false
    /// when the file is no backup.
    func restoreIfBackup(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        let head = (try? handle.read(upToCount: 64)) ?? Data()
        try? handle.close()
        if head.starts(with: Data("THRN".utf8)) {
            restoreRwl(url)
            return true
        }
        // JSONEncoder does not guarantee key order; a backup's format may follow a large database.
        struct BackupHeader: Decodable {
            let format: String
            let version: Int?
        }
        let decoder = JSONDecoder()
        guard (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0 <= 64 << 20, let data = try? Data(contentsOf: url),
              let header = try? decoder.decode(BackupHeader.self, from: data),
              header.format == "rawline-ios-backup" else { return false }
        // Every backup this app writes carries its version: one without it is not one of ours.
        guard let version = header.version else {
            message = String(localized: "Резервная копия повреждена")
            return true
        }
        guard version == 1 else {
            message = String(localized: "Неподдерживаемая версия резервной копии: \(version)")
            return true
        }
        decoder.dateDecodingStrategy = .iso8601
        guard let backup = try? decoder.decode(IOSBackup.self, from: data) else {
            message = String(localized: "Резервная копия повреждена")
            return true
        }
        replaceAll(database: backup.database, settings: backup.settings)
        if let routes = backup.routeProfiles {
            RouteProfileStore.shared.profiles = routes
            RouteProfileStore.shared.currentID = routes.contains { $0.id == backup.currentRoute } ? backup.currentRoute : nil
        }
        message = String(localized: "Восстановлено серверов: \(backup.database.profiles.count)")
        return true
    }

    private func restoreRwl(_ url: URL) {
        let dbURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".db")
        defer { try? FileManager.default.removeItem(at: dbURL) }
        var error: NSError?
        _ = RliosExtractBackupDatabase(url.path, dbURL.path, &error)
        if let error {
            message = error.localizedDescription
            return
        }
        var sqlite: OpaquePointer?
        guard sqlite3_open_v2(dbURL.path, &sqlite, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else {
            message = String(localized: "Не удалось открыть базу резервной копии")
            sqlite3_close(sqlite)
            return
        }
        defer { sqlite3_close(sqlite) }
        func rows(_ sql: String, _ each: (OpaquePointer) -> Void) {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(sqlite, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return }
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW { each(stmt) }
        }
        func text(_ stmt: OpaquePointer, _ i: Int32) -> String {
            sqlite3_column_text(stmt, i).map { String(cString: $0) } ?? ""
        }
        var sound = false
        rows("PRAGMA quick_check(1)") { sound = text($0, 0) == "ok" }
        guard sound else {
            message = String(localized: "Резервная копия повреждена")
            return
        }
        // Groups with a URL are subscriptions; their profiles stay with them until the next update.
        var subscriptions: [Int64: Subscription] = [:]
        rows("SELECT id, name, url FROM groups") { stmt in
            let url = text(stmt, 2).trimmingCharacters(in: .whitespaces)
            guard let u = URL(string: url), ["http", "https"].contains(u.scheme?.lowercased() ?? "") else { return }
            let name = text(stmt, 1)
            // A subscription already here keeps its own id, so the backup's servers join it rather than a
            // copy that is then left out (which orphaned them).
            subscriptions[sqlite3_column_int64(stmt, 0)] = db.subscriptions.first { $0.url == url }
                ?? Subscription(name: name.isEmpty ? (u.host ?? url) : name, url: url)
        }
        var added: [StoredProfile] = []
        var skipped = 0
        rows("SELECT name, outbound_json, gid FROM profiles ORDER BY gid, id") { stmt in
            let name = text(stmt, 0)
            guard var outbound = (try? JSONSerialization.jsonObject(with: Data(text(stmt, 1).utf8))) as? [String: Any] else {
                skipped += 1
                return
            }
            if !name.isEmpty { outbound["tag"] = name }
            guard let raw = try? JSONSerialization.data(withJSONObject: outbound) else { skipped += 1; return }
            var parseError: NSError?
            let output = RliosParseLinks(String(decoding: raw, as: UTF8.self), &parseError)
            let group = subscriptions[sqlite3_column_int64(stmt, 2)]?.id.uuidString
            let parsed = parseError == nil ? StoredProfile.fromParserOutput(output, group: group) : []
            if parsed.isEmpty { skipped += 1 }
            added.append(contentsOf: parsed)
        }
        // The same copy restored again adds nothing twice.
        var present = Set(db.profiles.map(Self.identity))
        added = added.filter { present.insert(Self.identity($0)).inserted }
        let existing = Set(db.subscriptions.map(\.id))
        var next = db
        var seen = Set<UUID>()
        next.subscriptions.append(contentsOf: subscriptions.values.filter { !existing.contains($0.id) && seen.insert($0.id).inserted })
        next.profiles.append(contentsOf: added)
        if next.selected == nil { next.selected = added.first(where: \.supported)?.id }
        replaceAll(database: next, settings: settings)
        message = String(localized: "Из резервной копии: серверов \(added.count), подписок \(subscriptions.count), пропущено \(skipped)")
    }
}

/// The system share sheet for a file.
/// The system share sheet, presented by UIKit from the view it is attached to: on iPad it is a
/// popover anchored there (a UIActivityViewController inside a SwiftUI sheet has no anchor).
struct SharePresenter: UIViewRepresentable {
    @Binding var target: ShareTarget?

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = false
        return view
    }

    func updateUIView(_ view: UIView, context: Context) {
        guard let target, context.coordinator.shown != target.id else { return }
        context.coordinator.shown = target.id
        DispatchQueue.main.async {
            guard var top = view.window?.rootViewController else {
                self.target = nil
                context.coordinator.shown = nil
                return
            }
            while let next = top.presentedViewController, !next.isBeingDismissed { top = next }
            let controller = UIActivityViewController(activityItems: [target.url], applicationActivities: nil)
            controller.popoverPresentationController?.sourceView = view
            controller.popoverPresentationController?.sourceRect = view.bounds
            controller.completionWithItemsHandler = { _, _, _, _ in
                context.coordinator.shown = nil
                self.target = nil
            }
            top.present(controller, animated: true)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }
    final class Coordinator { var shown: String? }
}

extension View {
    /// Shares the file of `target` while it is set.
    func shareSheet(_ target: Binding<ShareTarget?>) -> some View {
        background(SharePresenter(target: target))
    }
}

/// Files that come in or go out through the temporary folder: backups, account profiles, logs.
enum TransferFile {
    /// Exports hold keys and tokens. Sharing may still read the file after the sheet closes, so it goes an hour
    /// later, the next time the app comes forward.
    static func sweep() {
        let manager = FileManager.default
        let files = (try? manager.contentsOfDirectory(at: manager.temporaryDirectory, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        for file in files where file.lastPathComponent.lowercased().contains("rawline") {
            let written = (try? file.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            if written < Date().addingTimeInterval(-3600) { try? manager.removeItem(at: file) }
        }
    }

    /// The text of a picked or opened file, refused before it is read when it is too big to be one.
    static func text(_ url: URL, limit: Int = 16 << 20) throws -> String {
        if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > limit {
            throw VKError(String(localized: "Файл слишком большой"))
        }
        return try String(contentsOf: url, encoding: .utf8)
    }
}

struct ShareTarget: Identifiable {
    let url: URL
    var id: String { url.path }
}

/// The tables of a fresh desktop `rawline.db` (RawlineMobile's DesktopSchema.DDL); update together with it.
enum RwlSchema {
    static let ddl = [
        "CREATE TABLE IF NOT EXISTS entity_ids (profile_last_id INTEGER NOT NULL DEFAULT 0, group_last_id INTEGER NOT NULL DEFAULT 0, route_profile_last_id INTEGER NOT NULL DEFAULT 0, otp_profile_last_id INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS profiles (id INTEGER PRIMARY KEY, type TEXT NOT NULL, name TEXT, gid INTEGER NOT NULL DEFAULT 0, latency INTEGER NOT NULL DEFAULT 0, dl_speed TEXT, ul_speed TEXT, test_country TEXT, ip_out TEXT, outbound_json TEXT NOT NULL, traffic_dl INTEGER NOT NULL DEFAULT 0, traffic_up INTEGER NOT NULL DEFAULT 0, endpoint_json TEXT NOT NULL DEFAULT '{}', service_checks TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), FOREIGN KEY(gid) REFERENCES groups(id) ON DELETE CASCADE)",
        "ALTER TABLE profiles ADD COLUMN latency_at INTEGER NOT NULL DEFAULT 0",
        "CREATE INDEX IF NOT EXISTS idx_profiles_name ON profiles(name)",
        "CREATE TABLE IF NOT EXISTS groups (id INTEGER PRIMARY KEY, archive INTEGER NOT NULL DEFAULT 0, skip_auto_update INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', url TEXT, info TEXT, sub_last_update INTEGER NOT NULL DEFAULT 0, front_proxy_id INTEGER NOT NULL DEFAULT -1, landing_proxy_id INTEGER NOT NULL DEFAULT -1, column_width_json TEXT, profiles_json TEXT NOT NULL DEFAULT '[]', scroll_last_profile INTEGER NOT NULL DEFAULT -1, auto_clear_unavailable INTEGER NOT NULL DEFAULT 0, test_sort_by INTEGER NOT NULL DEFAULT 0, traffic_sort_by INTEGER NOT NULL DEFAULT 0, test_items_to_show INTEGER NOT NULL DEFAULT 0, type_sort_by INTEGER NOT NULL DEFAULT 0, sub_options_json TEXT NOT NULL DEFAULT '{}', sub_metadata_json TEXT NOT NULL DEFAULT '{}', sort_method INTEGER NOT NULL DEFAULT 0, sort_descending INTEGER NOT NULL DEFAULT 0, route_id INTEGER NOT NULL DEFAULT -1, import_sub_route INTEGER NOT NULL DEFAULT 0, pinned_json TEXT NOT NULL DEFAULT '[]', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))",
        "CREATE TABLE IF NOT EXISTS groups_order (group_id INTEGER NOT NULL PRIMARY KEY, display_order INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS route_profiles (id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', default_outbound_id INTEGER NOT NULL DEFAULT -1, is_raw INTEGER NOT NULL DEFAULT 0, raw_route TEXT NOT NULL DEFAULT '', prevent_modifications INTEGER NOT NULL DEFAULT 0, is_remote INTEGER NOT NULL DEFAULT 0, remote_url TEXT NOT NULL DEFAULT '', auto_update INTEGER NOT NULL DEFAULT 0, remote_last_update INTEGER NOT NULL DEFAULT 0, endpoint_profile_ids TEXT NOT NULL DEFAULT '[]', inner_hop_endpoint_ids TEXT NOT NULL DEFAULT '[]', dns_json TEXT NOT NULL DEFAULT '', custom_dns INTEGER NOT NULL DEFAULT 0, source_gid INTEGER NOT NULL DEFAULT -1, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))",
        "CREATE TABLE IF NOT EXISTS route_rules (route_profile_id INTEGER NOT NULL, rule_order INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '', type INTEGER NOT NULL DEFAULT 0, ip_version TEXT, network TEXT, protocol TEXT, inbound_json TEXT, domain_json TEXT, domain_suffix_json TEXT, domain_keyword_json TEXT, domain_regex_json TEXT, source_ip_cidr_json TEXT, source_ip_is_private INTEGER NOT NULL DEFAULT 0, ip_cidr_json TEXT, ip_is_private INTEGER NOT NULL DEFAULT 0, source_port_json TEXT, source_port_range_json TEXT, port_json TEXT, port_range_json TEXT, process_name_json TEXT, process_path_json TEXT, process_path_regex_json TEXT, rule_set_json TEXT, invert INTEGER NOT NULL DEFAULT 0, outbound_id INTEGER NOT NULL DEFAULT -2, action TEXT NOT NULL DEFAULT 'route', reject_method TEXT, no_drop INTEGER NOT NULL DEFAULT 0, override_address TEXT, override_port TEXT, sniffers_json TEXT, sniff_override_dest INTEGER NOT NULL DEFAULT 0, strategy TEXT, wifi_ssid_json TEXT, wifi_bssid_json TEXT, tls_spoof TEXT, tls_spoof_method TEXT, package_name_json TEXT, tls_fragment INTEGER NOT NULL DEFAULT 0, tls_fragment_fallback_delay TEXT, tls_record_fragment INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, network_type_json TEXT, network_is_expensive INTEGER NOT NULL DEFAULT 0, package_name_regex_json TEXT, PRIMARY KEY (route_profile_id, rule_order), FOREIGN KEY(route_profile_id) REFERENCES route_profiles(id) ON DELETE CASCADE)",
        "CREATE TABLE IF NOT EXISTS otp_profiles (id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', issuer TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL DEFAULT '', algorithm INTEGER NOT NULL DEFAULT 0, type INTEGER NOT NULL DEFAULT 0, digits INTEGER NOT NULL DEFAULT 6, period INTEGER NOT NULL DEFAULT 30, counter INTEGER NOT NULL DEFAULT 0, sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))",
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS markers (key TEXT PRIMARY KEY, marked_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))",
    ]
}
