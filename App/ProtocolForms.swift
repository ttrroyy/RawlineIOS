import RawlineCore
import SwiftUI

/// The profile screens of RawlineMobile as data (ProtocolForms.generated.swift) and the rules of their
/// activities for what each type and setting shows.
enum ProtocolForms {
    enum Kind { case text, secret, number, toggle, choice, list, block, headers, json }

    struct Field {
        let key: String
        let path: String
        let title: String
        let kind: Kind
        var options: [(String, String)] = []
        var fallback: String?
    }

    struct Section {
        let title: String
        let fields: [Field]
    }

    /// The screen of an editor JSON (ProfileSettingsRouter): Xray VLESS by its "protocol", the rest by "type".
    static func screen(for object: [String: Any]) -> String? {
        if object["protocol"] as? String == "vless" { return "xray_vless" }
        switch object["type"] as? String ?? "" {
        case "vless", "vmess", "trojan": return "standard_v2ray"
        case "hysteria", "hysteria2": return "hysteria"
        case "wireguard", "amneziawg", "awg": return "wireguard"
        case "dnstt", "vaydns": return "dnstt"
        case "openvpn-client": return "openvpn"
        case let type where screens[type] != nil: return type
        default: return nil
        }
    }

    /// Where a field lives for this profile when the type moves it (Hysteria 2's obfuscation password).
    static func path(_ field: Field, in object: [String: Any], screen: String) -> String {
        let type = object["type"] as? String
        if screen == "hysteria", field.key == "obfs", type == "hysteria2" { return "obfs.password" }
        // sing-box's Hysteria (v1) takes the text password as auth_str; auth is base64 bytes.
        if screen == "hysteria", field.key == "auth", type == "hysteria", object["auth"] == nil { return "auth_str" }
        // Xray keeps the REALITY key our links write under publicKey ("password" is its alias).
        if field.path == "streamSettings.realitySettings.password" { return "streamSettings.realitySettings.publicKey" }
        // sing-box's TrustTunnel: quic_congestion_control.
        if screen == "trusttunnel", field.key == "congestion_control" { return "quic_congestion_control" }
        if screen == "xray_vless" {
            // A profile imported as Xray JSON may keep its server under vnext and XHTTP's options under extra.
            if field.path.hasPrefix("settings."), ProfileFormFields.value(object, "settings.vnext") != nil {
                let name = field.path.dropFirst("settings.".count)
                return "settings.vnext.0." + (name == "address" || name == "port" ? "" : "users.0.") + name
            }
            let xhttp = "streamSettings.xhttpSettings."
            if field.path.hasPrefix(xhttp), !["host", "path", "mode"].contains(String(field.path.dropFirst(xhttp.count))),
               ProfileFormFields.value(object, xhttp + "extra") != nil {
                return xhttp + "extra." + field.path.dropFirst(xhttp.count)
            }
        }
        // WebSocket has no host option: the Host header.
        if field.key == "transport.host", ProfileFormFields.value(object, "transport.type") as? String == "ws" { return "transport.headers.Host" }
        return field.path
    }

    private static let dnsttBackends = ["socks", "shadowsocks", "ssh"]

    /// What a field shows. DNSTT folds a few settings as Android does (DnsttSettingsActivity): the mode with its
    /// compatible variant, the service behind the tunnel, the resolvers as lines.
    static func read(_ field: Field, in object: [String: Any], screen: String) -> Any? {
        if screen == "dnstt" {
            switch field.key {
            case "mode":
                guard object["mode"] as? String == "vaydns" else { return "dnstt" }
                return object["dnstt_compat"] as? Bool == true ? "vaydns_compat" : "vaydns"
            case "backend": return dnsttBackends.first { object[$0] != nil } ?? ""
            case "resolvers.lines": return RliosResolverLines(json(object["resolvers"])).split(separator: "\n").map(String.init)
            case "tcp_fallback": return (object["resolvers"] as? [[String: Any]] ?? []).contains { $0["tcp_fallback"] as? Bool == true }
            default: break
            }
        }
        switch (screen, field.key) {
        case ("hysteria", "auth_type"): return object["auth"] != nil ? "BASE64" : object["auth_str"] != nil ? "STRING" : ""
        case ("hysteria", "realm_enabled"), ("wireguard", "enable_amnezia"): return object[field.path] != nil
        // The core reads the option as a boolean or as an object with "enabled".
        case ("openconnect", "server"): return serverParts(object).host
        case ("openconnect", "serverPort"): return serverParts(object).port
        case ("openconnect", "server_path"): return serverParts(object).path
        case ("xray_vless", "streamSetting.ws.ed"), ("xray_vless", "streamSetting.httpupgrade.ed"):
            return earlyData(object, path: earlyDataPath(field)).size
        case ("xray_vless", "streamSetting.xdnsResolvers"):
            let settings = xdnsMask(object)?.mask["settings"] as? [String: Any]
            return RliosXDNSResolverLines(json(settings?["resolvers"])).split(separator: "\n").map(String.init)
        case ("xray_vless", _) where secretRows[field.key] != nil:
            let secrets = ProfileFormFields.value(object, xdriveSecrets) as? [String] ?? [], index = secretRows[field.key] ?? 0
            return secrets.indices.contains(index) && !secrets[index].isEmpty ? secrets[index] : nil
        case (_, "uot"): return (object["udp_over_tcp"] as? [String: Any])?["enabled"] ?? object["udp_over_tcp"]
        default: break
        }
        return ProfileFormFields.value(object, path(field, in: object, screen: screen))
    }

    static func write(_ field: Field, _ value: Any?, in object: inout [String: Any], screen: String) {
        if screen == "dnstt" {
            switch field.key {
            case "mode":
                let mode = value as? String ?? "dnstt"
                object["mode"] = mode == "dnstt" ? "dnstt" : "vaydns"
                object["dnstt_compat"] = mode == "vaydns_compat" ? true : nil
                if mode != "vaydns" { object["record_type"] = nil; object["client_id_size"] = nil }
                if mode == "dnstt" { object["max_qname_len"] = nil }
                return
            case "backend":
                let backend = value as? String ?? ""
                for key in dnsttBackends { object[key] = key == backend ? (object[key] ?? [String: Any]()) : nil }
                return
            case "resolvers.lines":
                let lines = (value as? [Any] ?? []).map { "\($0)" }.joined(separator: "\n")
                object["resolvers"] = array(RliosResolversFromLines(lines, json(object["resolvers"])))
                return
            case "tcp_fallback":
                object["resolvers"] = (object["resolvers"] as? [[String: Any]] ?? []).map { resolver in
                    var resolver = resolver
                    if (resolver["type"] as? String ?? "udp") == "udp" { resolver["tcp_fallback"] = value }
                    return resolver
                }
                return
            default: break
            }
        }
        switch (screen, field.key) {
        case ("hysteria", "protocol_version"):
            let new = value as? String ?? "hysteria2"
            guard new != object["type"] as? String else { return }
            object["type"] = new
            // The password and the obfuscation move to the other version's own options.
            if new == "hysteria2" {
                object["password"] = object["password"] ?? object["auth_str"]
                if let obfs = object["obfs"] as? String { object["obfs"] = ["type": "salamander", "password": obfs] }
                for key in ["auth", "auth_str", "recv_window_conn", "recv_window", "disable_mtu_discovery"] { object[key] = nil }
            } else {
                object["auth_str"] = object["auth_str"] ?? object["password"]
                object["obfs"] = (object["obfs"] as? [String: Any])?["password"]
                for key in ["password", "hop_interval_max", "bbr_profile", "brutal_debug", "disable_chrome_parrot", "realm"] { object[key] = nil }
            }
            return
        case ("hysteria", "obfs_type") where value == nil:
            object["obfs"] = nil
            return
        case ("hysteria", "auth_type"):
            let text = object["auth_str"] ?? object["auth"] ?? ""
            object["auth_str"] = value as? String == "STRING" ? text : nil
            object["auth"] = value as? String == "BASE64" ? text : nil
            return
        case ("hysteria", "realm_enabled"):
            object["realm"] = value as? Bool == true ? ["server_url": "", "realm_id": "", "stun_servers": [String]()] as [String: Any] : nil
            // The realm finds the server; the core takes no address beside it.
            if value as? Bool == true { for key in ["server", "server_port", "server_ports", "hop_interval", "hop_interval_max"] { object[key] = nil } }
            return
        case ("openconnect", "server"), ("openconnect", "serverPort"), ("openconnect", "server_path"):
            var parts = serverParts(object)
            if field.key == "server" {
                // A whole address may be pasted here.
                let typed = serverParts(["server": value ?? ""])
                parts = (typed.host, typed.port ?? parts.port, typed.path ?? parts.path)
            } else if field.key == "serverPort" { parts.port = value as? Int } else { parts.path = value as? String }
            let host = parts.host.contains(":") ? "[" + parts.host + "]" : parts.host
            let port = parts.port.map { $0 == 443 ? "" : ":\($0)" } ?? ""
            let path = parts.path.map { $0.hasPrefix("/") ? $0 : "/" + $0 } ?? ""
            object["server"] = host.isEmpty ? "" : host + port + path
            return
        case ("standard_v2ray", "transport.type") where value == nil || value as? String == "tcp":
            object["transport"] = nil
            return
        case ("snell", "version"):
            let gone = (value as? String) == "6" ? ["obfs_mode", "obfs_host"] : ["mode"]
            for key in gone { object[key] = nil }
        case ("xray_vless", "streamSetting.ws.ed"), ("xray_vless", "streamSetting.httpupgrade.ed"):
            let base = earlyData(object, path: earlyDataPath(field)).path, size = value as? Int ?? 0
            let full = size > 0 ? (base.isEmpty ? "/" : base) + (base.contains("?") ? "&" : "?") + "ed=\(size)" : base
            ProfileFormFields.set(&object, earlyDataPath(field).split(separator: ".").map(String.init), full.isEmpty ? nil : full)
            return
        case ("xray_vless", "streamSetting.xdnsResolvers"):
            guard let found = xdnsMask(object), var masks = ProfileFormFields.value(object, "streamSettings.finalmask.udp") as? [Any] else { return }
            var mask = found.mask, settings = mask["settings"] as? [String: Any] ?? [:]
            // Xray's own shape: objects with their addresses, not the lines typed here.
            let lines = (value as? [String] ?? []).joined(separator: "\n")
            settings["resolvers"] = lines.isEmpty ? nil : array(RliosXDNSResolversFromLines(lines, json(settings["resolvers"])))
            mask["settings"] = settings
            masks[found.index] = mask
            ProfileFormFields.set(&object, ["streamSettings", "finalmask", "udp"], masks)
            return
        case ("xray_vless", _) where secretRows[field.key] != nil:
            var secrets = ProfileFormFields.value(object, xdriveSecrets) as? [String] ?? []
            let index = secretRows[field.key] ?? 0
            while secrets.count <= index { secrets.append("") }
            secrets[index] = value as? String ?? ""
            // Google takes exactly three; S3 two, or three with a session token.
            if ProfileFormFields.value(object, "streamSettings.xdriveSettings.service") as? String == "s3" {
                secrets = Array(secrets.prefix(3))
                if secrets.count == 3, secrets[2].isEmpty { secrets.removeLast() }
            } else { while secrets.count < 3 { secrets.append("") } }
            ProfileFormFields.set(&object, xdriveSecrets.split(separator: ".").map(String.init), secrets.allSatisfy(\.isEmpty) ? nil : secrets)
            return
        case ("masque-client", "address"):
            // Bare addresses get their /32 or /128, as Android saves them.
            object["address"] = (value as? [Any])?.map { item -> String in
                let text = "\(item)"
                return text.contains("/") ? text : text + (text.contains(":") ? "/128" : "/32")
            }
            return
        case ("wireguard", "enable_amnezia"):
            object["amnezia_wg"] = value as? Bool == true ? (object["amnezia_wg"] ?? [String: Any]()) : nil
            return
        default: break
        }
        var stored = value
        if numericChoices.contains(field.key == "version" ? screen + ".version" : field.key), let text = value as? String { stored = Int(text) }
        let backend = screen == "dnstt" ? dnsttBackends.first { object[$0] != nil } : nil
        ProfileFormFields.set(&object, path(field, in: object, screen: screen).split(separator: ".").map(String.init), stored)
        // The service stays chosen with none of its fields set.
        if let backend, object[backend] == nil { object[backend] = [String: Any]() }
        if screen == "wireguard", field.path.hasPrefix("amnezia_wg."), object["amnezia_wg"] == nil { object["amnezia_wg"] = [String: Any]() }
    }

    private static let xdriveSecrets = "streamSettings.xdriveSettings.secrets"
    /// XDRIVE keeps its keys in one list, in the order its service wants.
    private static let secretRows = ["streamSetting.xdrive.clientId": 0, "streamSetting.xdrive.clientSecret": 1, "streamSetting.xdrive.refreshToken": 2,
                                     "streamSetting.xdrive.s3AccessKey": 0, "streamSetting.xdrive.s3SecretKey": 1, "streamSetting.xdrive.s3SessionToken": 2]

    /// OpenConnect's one server option is host[:port][/path].
    private static func serverParts(_ object: [String: Any]) -> (host: String, port: Int?, path: String?) {
        var text = (object["server"] as? String ?? "").trimmingCharacters(in: .whitespaces)
        if let scheme = text.range(of: "://") { text = String(text[scheme.upperBound...]) }
        var path: String?
        if let slash = text.firstIndex(where: { $0 == "/" || $0 == "?" }) {
            let rest = String(text[slash...])
            path = rest == "/" ? nil : rest
            text = String(text[..<slash])
        }
        if text.hasPrefix("["), let end = text.firstIndex(of: "]") {
            return (String(text[text.index(after: text.startIndex)..<end]), Int(text[text.index(after: end)...].dropFirst()), path)
        }
        guard text.filter({ $0 == ":" }).count == 1, let colon = text.firstIndex(of: ":") else { return (text, nil, path) }
        return (String(text[..<colon]), Int(text[text.index(after: colon)...]), path)
    }

    private static func earlyDataPath(_ field: Field) -> String { String(field.path.dropLast(".ed".count)) + ".path" }

    /// Xray reads the size of the early data from the path's query (?ed=2048).
    private static func earlyData(_ object: [String: Any], path: String) -> (path: String, size: Int?) {
        let full = ProfileFormFields.value(object, path) as? String ?? ""
        guard let mark = full.firstIndex(of: "?") else { return (full, nil) }
        var items = full[full.index(after: mark)...].split(separator: "&").map(String.init)
        let size = items.first { $0.hasPrefix("ed=") }.flatMap { Int($0.dropFirst(3)) }
        items.removeAll { $0.hasPrefix("ed=") }
        return (String(full[..<mark]) + (items.isEmpty ? "" : "?" + items.joined(separator: "&")), size)
    }

    private static func xdnsMask(_ object: [String: Any]) -> (index: Int, mask: [String: Any])? {
        let masks = ProfileFormFields.value(object, "streamSettings.finalmask.udp") as? [Any] ?? []
        for (index, item) in masks.enumerated() {
            if let mask = item as? [String: Any], mask["type"] as? String == "xdns" { return (index, mask) }
        }
        return nil
    }

    /// Header rows as Android has them: a line with the name, a line with the value.
    static func headersText(_ value: Any?) -> String {
        (value as? [String: Any] ?? [:]).sorted { $0.key < $1.key }.map { name, value in
            name + "\n" + ((value as? [Any])?.map { "\($0)" }.joined(separator: ", ") ?? "\(value)")
        }.joined(separator: "\n")
    }

    /// The same back; "Name: value" lines are understood too. nil: the lines do not pair up.
    static func headers(_ text: String) -> [String: Any]? {
        let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        var out: [String: Any] = [:]
        if lines.allSatisfy({ $0.contains(": ") }) {
            for line in lines {
                let parts = line.components(separatedBy: ": ")
                out[parts[0]] = parts.dropFirst().joined(separator: ": ")
            }
            return out
        }
        guard lines.count % 2 == 0 else { return nil }
        for i in stride(from: 0, to: lines.count, by: 2) { out[lines[i]] = lines[i + 1] }
        return out
    }

    /// Menus whose values the core reads as numbers.
    private static let numericChoices: Set<String> = ["realm_ip_version", "http_version", "shadowtls.version", "snell.version", "masque-client.version",
                                                      "http.version"]

    private static func json(_ value: Any?) -> String {
        guard let value, JSONSerialization.isValidJSONObject(value), let data = try? JSONSerialization.data(withJSONObject: value) else { return "[]" }
        return String(data: data, encoding: .utf8) ?? "[]"
    }

    private static func array(_ text: String) -> [Any]? {
        guard let list = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [Any], !list.isEmpty else { return nil }
        return list
    }

    /// The engine's own value where the setting is empty: DNSTT's differ by mode.
    static func fallback(_ field: Field, in object: [String: Any], screen: String) -> String? {
        guard screen == "dnstt", object["mode"] as? String != "vaydns" || object["dnstt_compat"] as? Bool == true else { return field.fallback }
        return ["max_qname_len": "253", "idle_timeout": "2m", "keepalive_interval": "10s"][field.key] ?? field.fallback
    }

    /// Android's "Default / On / Off (/ Custom)" menus over a boolean.
    static func isTriState(_ options: [(String, String)]) -> Bool {
        let values = options.map(\.1)
        return values == ["0", "1", "2"] || values == ["0", "1", "2", "3"]
    }

    static func listText(_ value: Any?) -> String {
        if let array = value as? [Any] { return array.map { "\($0)" }.joined(separator: ", ") }
        return value.map { "\($0)" } ?? ""
    }

    /// A comma- or line-separated list back into the JSON array (numbers stay numbers, as "reserved").
    static func list(_ text: String, like current: Any?) -> Any? {
        let items = text.split(whereSeparator: { $0 == "," || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        if items.isEmpty { return nil }
        if let array = current as? [Any], JSONKind.isNumber(array.first), items.allSatisfy({ Int($0) != nil }) {
            return items.compactMap { Int($0) }
        }
        return items
    }

    /// The setVisible rules of RawlineMobile's activities and preference blocks.
    static func visible(_ field: Field, in object: [String: Any], screen: String) -> Bool {
        let key = field.key
        func value(_ path: String) -> Any? { ProfileFormFields.value(object, path) }
        func on(_ path: String) -> Bool { value(path) as? Bool == true }
        func string(_ path: String) -> String { value(path).map { "\($0)" } ?? "" }
        let type = object["type"] as? String ?? ""

        switch screen {
        case "standard_v2ray":
            switch key {
            case "uuid", "packet_encoding": if type == "trojan" { return false }
            case "password": if type != "trojan" { return false }
            case "alter_id", "security", "global_padding", "authenticated_length": if type != "vmess" { return false }
            case "flow": if type != "vless" { return false }
            default: break
            }
        case "hysteria":
            let v2 = type == "hysteria2"
            if ["auth_type", "auth", "recv_window_conn", "recv_window", "disable_mtu_discovery"].contains(key), v2 { return false }
            if ["password", "obfs_type", "hop_interval_max", "bbr_profile", "disable_chrome_parrot"].contains(key), !v2 { return false }
            if ["min_packet_size", "max_packet_size"].contains(key) { return v2 && string("obfs.type") == "gecko" }
            if key == "obfs", v2 { return !string("obfs.type").isEmpty }
            if key == "auth" { return object["auth"] != nil || object["auth_str"] != nil }
            if key.hasPrefix("realm_") { return v2 && (key == "realm_enabled" || object["realm"] != nil) }
            if ["server", "serverPort", "server_ports", "hop_interval", "hop_interval_max"].contains(key), object["realm"] != nil { return false }
        case "socks":
            if key == "password" || key == "uot", string("version") == "4" { return false }
            // The network's gateway takes the address's place; the address stays in the profile.
            if key == "server" { return !on("use_gateway") }
        case "trusttunnel":
            if key == "dial.quic_opener" { return on("quic") }
        case "masque":
            // A TCP connection cannot move to another line.
            if key == "detour_handshake_only" { return string("http_version") != "2" }
        case "masque-client":
            // HTTP/1.1 reads no QUIC or HTTP/2 options, HTTP/2 only its own.
            let version = string("version")
            if version == "1", key.hasPrefix("quic.") || key == "http2_connect_mode" { return false }
            if version == "1" || version == "2",
               ["quic.initial_packet_size", "quic.disable_path_mtu_discovery", "dial.quic_opener"].contains(key) { return false }
        case "phobos":
            if key == "phobos_media_ssrc" { return string("masking") == "media" }
        case "snell":
            let v6 = string("version") == "6"
            if key == "mode" { return v6 }
            if key == "obfs_mode" || key == "obfs_host" { return !v6 }
        case "shadowtls":
            if key == "password", string("version") == "1" { return false }
        case "sudoku":
            // The core refuses TLS without the mask.
            if key == "http_mask_host" || field.path.hasPrefix("tls.") { return ProfileFormFields.value(object, "http_mask.enabled") as? Bool == true }
        case "dnstt":
            let mode = object["mode"] as? String ?? "dnstt", compatible = on("dnstt_compat")
            if key == "record_type" || key == "client_id_size" { return mode == "vaydns" && !compatible }
            if key == "max_qname_len" { return mode == "vaydns" }
            for (prefix, backend) in [("socks_", "socks"), ("ss_", "shadowsocks"), ("ssh_", "ssh")] where key.hasPrefix(prefix) {
                return object[backend] != nil
            }
        case "wireguard":
            if field.path.hasPrefix("amnezia_wg.") { return object["amnezia_wg"] != nil }
            let obfs = string("obfs.type")
            if key == "obfs_key" { return obfs == "wg-obfuscator" || obfs == "wgobfs" }
            if ["obfs_masking", "obfs_obfuscate_bytes", "obfs_media_ssrc"].contains(key) { return obfs == "wg-obfuscator" }
        case "xray_vless":
            // Xray's older names of the same networks.
            let network = ["tcp": "raw", "splithttp": "xhttp"][string("streamSettings.network")] ?? string("streamSettings.network")
            let security = string("streamSettings.security")
            if key == "streamSetting.xdnsResolvers" { return network == "kcp" && xdnsMask(object) != nil }
            if key.hasPrefix("streamSetting.xdrive.") {
                guard network == "xdrive" else { return false }
                let name = String(key.dropFirst("streamSetting.xdrive.".count)), service = string("streamSettings.xdriveSettings.service")
                if ["clientId", "clientSecret", "refreshToken"].contains(name) { return service == "google-drive" }
                if name.hasPrefix("s3") { return service == "s3" }
                if name == "secrets" || name == "template" { return service == "template" }
                if name.hasPrefix("front") { return service != "local" }
                return true
            }
            let parts = field.path.split(separator: ".")
            if parts.count > 2, parts[0] == "streamSettings" {
                let block = String(parts[1])
                if block == "tlsSettings" { return security == "tls" }
                if block == "realitySettings" { return security == "reality" }
                if block.hasSuffix("Settings") {
                    let net = String(block.dropLast("Settings".count))
                    return net == network || (net == "kcp" && network == "mkcp")
                }
            }
        default: break
        }

        // TlsBlock: TLS off hides the rest of it; Reality and ECH show their fields when on.
        if key.hasPrefix("tls.") {
            let hasSwitch = screens[screen]?.contains { $0.fields.contains { $0.key == "tls.enabled" } } ?? false
            if key != "tls.enabled", hasSwitch, !on("tls.enabled") { return false }
            if key == "tls.reality.public_key" || key == "tls.reality.short_id" { return on("tls.reality.enabled") }
            if key == "tls.ech.config" || key == "tls.ech.queryTarget" { return on("tls.ech.enabled") }
        }
        // TransportBlock: each transport type shows its own settings.
        if key.hasPrefix("transport."), key != "transport.type" {
            let t = string("transport.type")
            switch key {
            case "transport.host", "transport.path": return ["ws", "http", "httpupgrade"].contains(t)
            case "transport.headers": return ["ws", "http", "httpupgrade"].contains(t)
            case "transport.method": return t == "http"
            case "transport.idle_timeout", "transport.ping_timeout": return t == "http" || t == "grpc"
            case "transport.max_early_data", "transport.early_data_header_name": return t == "ws"
            case "transport.service_name": return t == "grpc"
            default: return !t.isEmpty
            }
        }
        // MuxBlock: the multiplexer's settings while it is on; Brutal's speeds while Brutal is.
        if key.hasPrefix("multiplex."), key != "multiplex.enabled" {
            // Xray's own form keeps it under mux.
            let base = field.path.hasPrefix("mux.") ? "mux" : "multiplex"
            if !on(base + ".enabled") { return false }
            if key == "multiplex.brutal.up_mbps" || key == "multiplex.brutal.down_mbps" { return on("multiplex.brutal.enabled") }
        }
        return true
    }
}
