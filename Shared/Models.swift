import Foundation

/// One server. `json` is the rlios.Profile produced by the Go link parser (outbound included);
/// the other fields are copies for the UI.
struct StoredProfile: Codable, Identifiable, Hashable {
    var id = UUID()
    var name: String
    var type: String
    var supported: Bool
    var native: Bool
    var note: String?
    var group: String?
    var link: String?
    var json: String
    /// Made here (a WARP): the update of the subscription it was put into leaves it alone.
    var local: Bool?

    var isGroup: Bool { type == "chain" || type == "urltest" }

    /// An auto-select group that also sets freezing servers aside (rlios.Profile.StallCheck).
    var stallCheck: Bool {
        guard type == "urltest", let object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { return false }
        return object["stall_check"] as? Bool ?? false
    }

    /// The group's JSON with another name or stall check.
    static func groupJSON(_ json: String, name: String? = nil, stallCheck: Bool) -> String {
        guard var object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { return json }
        if let name, !name.isEmpty { object["name"] = name }
        if stallCheck { object["stall_check"] = true } else { object.removeValue(forKey: "stall_check") }
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return json }
        return String(decoding: data, as: UTF8.self)
    }

    /// Builds profiles from the JSON array RliosParseLinks returns.
    static func fromParserOutput(_ output: String, group: String?) -> [StoredProfile] {
        guard let data = output.data(using: .utf8),
              let items = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return [] }
        return items.compactMap { item in
            guard let raw = try? JSONSerialization.data(withJSONObject: item),
                  let json = String(data: raw, encoding: .utf8) else { return nil }
            return StoredProfile(
                name: item["name"] as? String ?? "?",
                type: item["type"] as? String ?? "?",
                supported: item["supported"] as? Bool ?? false,
                native: item["native"] as? Bool ?? false,
                note: item["note"] as? String,
                group: group,
                link: (item["link"] as? String).flatMap { $0.isEmpty ? nil : $0 },
                json: json
            )
        }
    }
}

struct Subscription: Codable, Identifiable, Hashable {
    var id = UUID()
    var name: String
    var url: String
    var updated: Date?
    /// What the provider says about it (rlios.SubscriptionInfo).
    var info: SubscriptionInfo?
    /// Name filters, case-insensitive regular expressions (RawlineMobile's SubscriptionNameFilter).
    var include: String?
    var exclude: String?
    /// Off: only updated by hand.
    var autoUpdate: Bool?
    /// The provider's routing (rlios.ProviderRoute JSON), applied while one of its servers runs.
    var route: String?
    var useRoute: Bool?
    /// User overrides for provider routing geo files (geosite_url / geoip_url), preserved across subscription refreshes.
    var customGeoSiteURL: String?
    var customGeoIPURL: String?
    /// The link it came from was encrypted: its URL is not shown.
    var hidden: Bool?
    var lastError: String?
    /// Exit countries by two-letter code: "HK,JP" keeps only those, "!RU" removes one (App/CountryFilter.swift).
    var countries: String?
    /// RawlineMobile's group settings: the servers' order (0 as listed, 1 by ping, 2 by name), what an update
    /// drops, the request it makes, how often it runs and whether the info card shows.
    var sortRule: Int?
    var removeDuplicates: Bool?
    var removeInvalid: Bool?
    var ignoreFilters: Bool?
    var timeoutSeconds: Int?
    var userAgent: String?
    var updateMinutes: Int?
    /// Loaded without checking its site's certificate; the servers' own TLS settings stay as they are.
    var allowInsecureRequests: Bool?
    var showInfoCard: Bool?

    /// Seconds between automatic updates: the period set here, else the provider's interval, else 12 hours.
    var interval: TimeInterval {
        if let minutes = updateMinutes, minutes > 0 { return TimeInterval(max(15, minutes) * 60) }
        return TimeInterval(intervalHours * 3600)
    }

    /// Hours between automatic updates: the provider's interval, else 12.
    var intervalHours: Int { max(1, info?.intervalHours ?? 12) }
}

/// Mirrors rlios.SubscriptionInfo.
struct SubscriptionInfo: Codable, Hashable {
    var upload: Int64?
    var download: Int64?
    var total: Int64?
    var expire: Int64?
    var hasQuota: Bool?
    var intervalHours: Int?
    var title: String?
    var webURL: String?
    var supportURL: String?
    var announce: String?

    enum CodingKeys: String, CodingKey {
        case upload, download, total, expire, hasQuota = "has_quota", intervalHours = "interval_hours", title
        case webURL = "web_url", supportURL = "support_url", announce
    }
}

struct ProfileDatabase: Codable {
    var profiles: [StoredProfile] = []
    var subscriptions: [Subscription] = []
    var selected: UUID?
    var defaultGroupHidden: Bool?

    var isDefaultGroupHidden: Bool { defaultGroupHidden == true }

    /// The file exists but could not be read (the device not unlocked since boot): saving an empty list
    /// over it would wipe every server, so saves are refused until a load succeeds.
    private(set) static var unreadable = false

    static func load() -> ProfileDatabase {
        writer.sync { read() }
    }

    private static func read() -> ProfileDatabase {
        let file = AppGroup.profilesFile
        guard FileManager.default.fileExists(atPath: file.path) else {
            unreadable = false
            return ProfileDatabase()
        }
        guard let data = try? Data(contentsOf: file) else {
            unreadable = true
            return ProfileDatabase()
        }
        unreadable = false
        do {
            return try JSONDecoder().decode(ProfileDatabase.self, from: data)
        } catch {
            // A damaged file is kept aside before the empty list replaces it.
            let aside = file.deletingLastPathComponent()
                .appendingPathComponent("profiles.damaged-\(Int(Date().timeIntervalSince1970)).json")
            try? FileManager.default.copyItem(at: file, to: aside)
            return ProfileDatabase()
        }
    }

    /// Every write and read of the file, in the order they were asked for.
    private static let writer = DispatchQueue(label: "app.rawline.ios.profiles", qos: .userInitiated)

    func save() throws { try Self.writer.sync { try write() } }

    /// Beside the screen; what is saved or read after it still comes after it.
    func saveLater(_ failed: @escaping @MainActor (Error) -> Void) {
        Self.writer.async {
            do { try write() } catch { Task { @MainActor in failed(error) } }
        }
    }

    private func write() throws {
        let data = try JSONEncoder().encode(self)
        try data.write(to: AppGroup.profilesFile, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

/// Mirrors rlios.DNSSettings: RawlineMobile's DNS settings beyond the two servers.
struct DNSOptions: Codable, Equatable {
    struct Rule: Codable, Equatable, Identifiable, Hashable {
        var id = UUID()
        var disabled = false
        /// v2ray forms: example.com, full:, keyword:, regexp:, geosite:, rule-set:.
        var sites: [String] = []
        var server = "https://1.1.1.1/dns-query"
        var direct = false
    }

    var remoteNoIPv6 = false
    var directNoIPv6 = false
    /// Finds the DNS servers' own names; empty is the system's DNS.
    var local = ""
    /// "" for the remote server, "direct" for the direct one.
    var final = ""
    var routingOff = false
    var fakeIP = false
    var fakeIPv4Only = false
    var hosts: [String] = []
    var rules: [Rule] = []
    var noCache = false
    var noExpire = false
    var capacity = 0
    var optimistic = false
    var optimisticTimeout = ""
    var persist = false
    var timeout = ""
    var reverse = false

    enum CodingKeys: String, CodingKey {
        case remoteNoIPv6 = "remote_no_ipv6", directNoIPv6 = "direct_no_ipv6", local, final, routingOff = "routing_off"
        case fakeIP = "fake_ip", fakeIPv4Only = "fake_ipv4_only", hosts, rules, noCache = "no_cache", noExpire = "no_expire"
        case capacity, optimistic, optimisticTimeout = "optimistic_timeout", persist, timeout, reverse
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func flag(_ key: CodingKeys) -> Bool { (try? c.decode(Bool.self, forKey: key)) ?? false }
        func text(_ key: CodingKeys) -> String { (try? c.decode(String.self, forKey: key)) ?? "" }
        remoteNoIPv6 = flag(.remoteNoIPv6)
        directNoIPv6 = flag(.directNoIPv6)
        local = text(.local)
        final = text(.final)
        routingOff = flag(.routingOff)
        fakeIP = flag(.fakeIP)
        fakeIPv4Only = flag(.fakeIPv4Only)
        hosts = (try? c.decode([String].self, forKey: .hosts)) ?? []
        rules = (try? c.decode([Rule].self, forKey: .rules)) ?? []
        noCache = flag(.noCache)
        noExpire = flag(.noExpire)
        capacity = (try? c.decode(Int.self, forKey: .capacity)) ?? 0
        optimistic = flag(.optimistic)
        optimisticTimeout = text(.optimisticTimeout)
        persist = flag(.persist)
        timeout = text(.timeout)
        reverse = flag(.reverse)
    }
}

/// Mirrors rlios.Settings (go/rlios/config.go); keys must match its JSON tags.
struct VPNSettings: Codable, Equatable {
    var logLevel = "info"
    var remoteDNS = "https://1.1.1.1/dns-query"
    var directDNS = "local"
    /// 0 = automatic: sing-box uses 4064 in a Network Extension.
    var mtu = 0
    var ipv6 = true
    var bypassLAN = true
    var sniff = true
    var strictRoute = false
    var directDomains: [String] = []
    var directCIDRs: [String] = []
    var directRU = false
    var ruleSets: [RuleSet] = []
    /// The clash API on loopback for the traffic and connections screens (rlios.Settings.Stats).
    var stats = true
    /// The sing-box dashboard served by the tunnel (costs some of the extension's memory).
    var dashboard = false
    /// Guards the loopback APIs; made once per install.
    var apiSecret = UUID().uuidString
    /// Set only in the copy the app builds a config from: where the dashboard was unpacked.
    var dashboardPath: String?
    /// Subscription requests send this device's HWID headers (x-hwid, x-device-os, …) like Happ.
    var subscriptionHWID = false
    /// A SOCKS5/HTTP proxy for the local network (rlios.Settings.LANShare).
    var lanShare = false
    var lanPort = 2080
    var lanUser = ""
    var lanPass = ""
    /// Sharing stops by itself after ten minutes without another device, until the next connection.
    var lanAutoOff = false
    var dns = DNSOptions()
    /// jsDelivr host the rule-sets come through (rlios mirrorLink), 1 as on Android; 0 is GitHub itself.
    var ruleSetMirror = 1
    var ruleSetHours = 0
    var adblock = false
    var blockQUIC = false
    var sniffOverride = false
    var resolveStrategy = ""
    var xrayLogLevel = ""
    var ntp = false
    var ntpServer = ""
    // The app's own; the core does not read them.
    var testURL = ""
    var testTimeout = 5
    var updateOnOpen = false
    var pingOnOpen = false
    var connectOnOpen = false
    var userAgent = ""
    var subscriptionTimeout = 30
    /// A config with an Xray balancer is imported as separate servers instead of one that chooses by itself.
    var splitBalancers = false
    /// Remote route profiles are fetched again this often; 0 only by hand.
    var routeUpdateHours = 24
    /// Everything leaves through this WARP profile, itself reached through the selected server (rlios.Settings.Warp,
    /// put in by VPNController).
    var warpAll = false
    var warpProfile: UUID?
    /// iOS brings the tunnel back itself until it is switched off in the app (VPNController.prepareManager).
    var killSwitch = false
    /// Set only in the copy the app builds a config from, as dashboardPath: the rule lists the app came with.
    var bundledRuleSets: [String]?

    enum CodingKeys: String, CodingKey {
        case logLevel = "log_level", remoteDNS = "remote_dns", directDNS = "direct_dns", mtu, ipv6
        case bypassLAN = "bypass_lan", sniff, strictRoute = "strict_route"
        case directDomains = "direct_domains", directCIDRs = "direct_cidrs"
        case directRU = "direct_ru", ruleSets = "rule_sets"
        case stats, dashboard, apiSecret = "api_secret", dashboardPath = "dashboard_path"
        case subscriptionHWID = "subscription_hwid"
        case lanShare = "lan_share", lanPort = "lan_port", lanUser = "lan_user", lanPass = "lan_pass", lanAutoOff = "lan_auto_off"
        case dns, ruleSetMirror = "rule_set_mirror", ruleSetHours = "rule_set_hours", adblock, blockQUIC = "block_quic"
        case sniffOverride = "sniff_override", resolveStrategy = "resolve_strategy", xrayLogLevel = "xray_log_level"
        case ntp, ntpServer = "ntp_server"
        case testURL = "test_url", testTimeout = "test_timeout", updateOnOpen = "update_on_open", pingOnOpen = "ping_on_open"
        case connectOnOpen = "connect_on_open", userAgent = "user_agent", subscriptionTimeout = "subscription_timeout"
        case splitBalancers = "sub_split_xray_balancers"
        case routeUpdateHours = "route_update_hours"
        case warpAll = "warp_all", warpProfile = "warp_profile", killSwitch = "kill_switch", bundledRuleSets = "bundled_rule_sets"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = VPNSettings()
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? d.logLevel
        remoteDNS = try c.decodeIfPresent(String.self, forKey: .remoteDNS) ?? d.remoteDNS
        directDNS = try c.decodeIfPresent(String.self, forKey: .directDNS) ?? d.directDNS
        mtu = try c.decodeIfPresent(Int.self, forKey: .mtu) ?? d.mtu
        ipv6 = try c.decodeIfPresent(Bool.self, forKey: .ipv6) ?? d.ipv6
        bypassLAN = try c.decodeIfPresent(Bool.self, forKey: .bypassLAN) ?? d.bypassLAN
        sniff = try c.decodeIfPresent(Bool.self, forKey: .sniff) ?? d.sniff
        strictRoute = try c.decodeIfPresent(Bool.self, forKey: .strictRoute) ?? d.strictRoute
        directDomains = try c.decodeIfPresent([String].self, forKey: .directDomains) ?? []
        directCIDRs = try c.decodeIfPresent([String].self, forKey: .directCIDRs) ?? []
        directRU = try c.decodeIfPresent(Bool.self, forKey: .directRU) ?? false
        ruleSets = try c.decodeIfPresent([RuleSet].self, forKey: .ruleSets) ?? []
        stats = try c.decodeIfPresent(Bool.self, forKey: .stats) ?? d.stats
        dashboard = try c.decodeIfPresent(Bool.self, forKey: .dashboard) ?? false
        apiSecret = try c.decodeIfPresent(String.self, forKey: .apiSecret) ?? d.apiSecret
        subscriptionHWID = try c.decodeIfPresent(Bool.self, forKey: .subscriptionHWID) ?? false
        lanShare = try c.decodeIfPresent(Bool.self, forKey: .lanShare) ?? false
        lanPort = try c.decodeIfPresent(Int.self, forKey: .lanPort) ?? d.lanPort
        lanUser = try c.decodeIfPresent(String.self, forKey: .lanUser) ?? ""
        lanPass = try c.decodeIfPresent(String.self, forKey: .lanPass) ?? ""
        lanAutoOff = try c.decodeIfPresent(Bool.self, forKey: .lanAutoOff) ?? false
        dns = try c.decodeIfPresent(DNSOptions.self, forKey: .dns) ?? DNSOptions()
        ruleSetMirror = try c.decodeIfPresent(Int.self, forKey: .ruleSetMirror) ?? d.ruleSetMirror
        ruleSetHours = try c.decodeIfPresent(Int.self, forKey: .ruleSetHours) ?? 0
        adblock = try c.decodeIfPresent(Bool.self, forKey: .adblock) ?? false
        blockQUIC = try c.decodeIfPresent(Bool.self, forKey: .blockQUIC) ?? false
        sniffOverride = try c.decodeIfPresent(Bool.self, forKey: .sniffOverride) ?? false
        resolveStrategy = try c.decodeIfPresent(String.self, forKey: .resolveStrategy) ?? ""
        xrayLogLevel = try c.decodeIfPresent(String.self, forKey: .xrayLogLevel) ?? ""
        ntp = try c.decodeIfPresent(Bool.self, forKey: .ntp) ?? false
        ntpServer = try c.decodeIfPresent(String.self, forKey: .ntpServer) ?? ""
        testURL = try c.decodeIfPresent(String.self, forKey: .testURL) ?? ""
        testTimeout = try c.decodeIfPresent(Int.self, forKey: .testTimeout) ?? d.testTimeout
        updateOnOpen = try c.decodeIfPresent(Bool.self, forKey: .updateOnOpen) ?? false
        pingOnOpen = try c.decodeIfPresent(Bool.self, forKey: .pingOnOpen) ?? false
        connectOnOpen = try c.decodeIfPresent(Bool.self, forKey: .connectOnOpen) ?? false
        userAgent = try c.decodeIfPresent(String.self, forKey: .userAgent) ?? ""
        subscriptionTimeout = try c.decodeIfPresent(Int.self, forKey: .subscriptionTimeout) ?? d.subscriptionTimeout
        splitBalancers = try c.decodeIfPresent(Bool.self, forKey: .splitBalancers) ?? false
        routeUpdateHours = try c.decodeIfPresent(Int.self, forKey: .routeUpdateHours) ?? d.routeUpdateHours
        warpAll = try c.decodeIfPresent(Bool.self, forKey: .warpAll) ?? false
        warpProfile = try? c.decodeIfPresent(UUID.self, forKey: .warpProfile)
        killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? false
    }

    /// As ProfileDatabase.unreadable: the settings file exists but could not be read (before the first unlock).
    private(set) static var unreadable = false

    static func load() -> VPNSettings {
        let file = AppGroup.settingsFile
        guard FileManager.default.fileExists(atPath: file.path) else {
            unreadable = false
            let fresh = VPNSettings()
            try? fresh.save()
            return fresh
        }
        guard let data = try? Data(contentsOf: file) else {
            unreadable = true
            return VPNSettings()
        }
        unreadable = false
        let decoded = (try? JSONDecoder().decode(VPNSettings.self, from: data)) ?? VPNSettings()
        // Persist a newly generated api_secret immediately so the app, widget, Shortcuts and extension share it.
        if let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (raw["api_secret"] as? String ?? "").isEmpty {
            try? decoded.save()
        }
        return decoded
    }

    func save() throws {
        try JSONEncoder().encode(self).write(to: AppGroup.settingsFile, options: .atomic)
    }

    var json: String {
        guard let data = try? JSONEncoder().encode(self) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}

/// Mirrors rlios.RuleSet: a remote sing-box rule-set sent direct, through the proxy or blocked.
struct RuleSet: Codable, Equatable, Identifiable, Hashable {
    var id = UUID()
    var name: String
    var url: String
    var action: String

    enum CodingKeys: String, CodingKey { case name, url, action }

    init(name: String, url: String, action: String) {
        self.name = name
        self.url = url
        self.action = action
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        url = try c.decode(String.self, forKey: .url)
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? "proxy"
    }
}
