import SwiftUI

/// RawlineMobile's per-protocol profile screens (`ui/profile/*SettingsActivity`, `res/xml/*_preferences.xml`) over
/// the editor's JSON: the same sections, fields, Russian titles and choices, generated into
/// ProtocolForms.generated.swift by tools/gen_protocol_forms.py, and the same rules for what shows when (TLS off
/// hides its fields, the transport type picks its own, and so on). A field writes straight into the JSON text;
/// an empty one removes its key. Whatever has no field stays editable in the JSON below.
struct ProfileFormFields: View {
    @Binding var text: String

    var body: some View {
        if let object = Self.object(text), let screen = ProtocolForms.screen(for: object),
           let sections = ProtocolForms.screens[screen] {
            ForEach(Array(sections.enumerated()), id: \.offset) { _, section in
                let fields = section.fields.filter { ProtocolForms.visible($0, in: object, screen: screen) }
                if !fields.isEmpty {
                    Section(section.title.isEmpty ? "Основное" : section.title) {
                        ForEach(fields, id: \.key) { field in row(field, object, screen) }
                    }.mobileRow()
                }
            }
        }
    }

    @ViewBuilder
    private func row(_ field: ProtocolForms.Field, _ object: [String: Any], _ screen: String) -> some View {
        let current = ProtocolForms.read(field, in: object, screen: screen)
        let fallback = ProtocolForms.fallback(field, in: object, screen: screen)
        let write = { (value: Any?) in self.write(field, value, screen) }
        switch field.kind {
        case .toggle:
            Toggle(field.title, isOn: Binding(
                get: { (current as? Bool) ?? (fallback == "true") },
                set: { (on: Bool) in write(on ? true : (fallback == "true" ? false : nil)) }))
        case .choice:
            let tri = ProtocolForms.isTriState(field.options)
            let options = field.options.contains(where: { $0.1 == "" }) || tri ? field.options : [("Не задано", "")] + field.options
            PrefChoiceRow(title: field.title, options: options, selection: Binding(
                get: { () -> String in
                    if tri { return (current as? Bool).map { $0 ? "1" : "2" } ?? "0" }
                    return current.map { "\($0)" } ?? (fallback ?? "")
                },
                set: { (value: String) in
                    if tri { write(value == "0" ? nil : value != "2") }
                    else if value.isEmpty { write(nil) }
                    else if JSONKind.isNumber(current), let n = Int(value) { write(n) }
                    else { write(value) }
                }))
        case .number:
            PrefTextRow(title: field.title, value: Binding(
                get: { current.map { "\($0)" } ?? "" },
                set: { (value: String) in
                    let t = value.trimmingCharacters(in: .whitespaces)
                    write(t.isEmpty ? nil : (Int(t).map { $0 as Any } ?? Double(t).map { $0 as Any } ?? t))
                }), numeric: true, placeholder: fallback)
        case .list:
            PrefTextRow(title: field.title, value: Binding(
                get: { ProtocolForms.listText(current).replacingOccurrences(of: ", ", with: "\n") },
                set: { (value: String) in write(ProtocolForms.list(value, like: current)) }), multiline: true)
        case .headers:
            PrefTextRow(title: field.title, value: Binding(
                get: { ProtocolForms.headersText(current) },
                set: { (value: String) in
                    if let headers = ProtocolForms.headers(value) { write(headers.isEmpty ? nil : headers) }
                }), multiline: true)
        case .json:
            PrefTextRow(title: field.title, value: Binding(
                get: { Self.pretty(current) },
                set: { (value: String) in
                    if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { write(nil) }
                    else if let object = Self.object(value) { write(object) }
                }), multiline: true)
        case .block:
            PrefTextRow(title: field.title, value: Binding(
                get: { (current as? [Any])?.map { "\($0)" }.joined(separator: "\n") ?? current.map { "\($0)" } ?? "" },
                set: { (value: String) in write(value.isEmpty ? nil : value) }), secret: true, multiline: true)
        case .secret:
            PrefTextRow(title: field.title, value: Binding(
                get: { current.map { "\($0)" } ?? "" },
                set: { (value: String) in write(value.isEmpty ? nil : value) }), secret: true)
        case .text:
            PrefTextRow(title: field.title, value: Binding(
                get: { current.map { "\($0)" } ?? "" },
                set: { (value: String) in
                    if value.isEmpty { write(nil) }
                    else if JSONKind.isNumber(current), let n = Int(value) { write(n) }
                    else { write(value) }
                }), placeholder: fallback)
        }
    }

    private func write(_ field: ProtocolForms.Field, _ newValue: Any?, _ screen: String) {
        guard var object = Self.object(text) else { return }
        let path = ProtocolForms.path(field, in: object, screen: screen)
        ProtocolForms.write(field, newValue, in: &object, screen: screen)
        // A uTLS fingerprint only applies with uTLS on (sing-box), as Android's TLS block writes it.
        if path == "tls.utls.fingerprint" {
            Self.set(&object, ["tls", "utls", "enabled"], newValue == nil ? nil : true)
        }
        if let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
           let json = String(data: data, encoding: .utf8) {
            text = json
        }
    }

    // MARK: JSON access (a number in a path is an index: "peers.0.address")

    static func pretty(_ value: Any?) -> String {
        guard let value = value as? [String: Any],
              let data = try? JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) else { return "" }
        return String(data: data, encoding: .utf8) ?? ""
    }

    static func object(_ text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    static func value(_ object: [String: Any], _ path: String) -> Any? {
        var current: Any? = object
        for key in path.split(separator: ".") {
            if let index = Int(key) {
                guard let array = current as? [Any], array.indices.contains(index) else { return nil }
                current = array[index]
            } else {
                current = (current as? [String: Any])?[String(key)]
            }
        }
        return current
    }

    static func set(_ object: inout [String: Any], _ path: [String], _ value: Any?) {
        guard let first = path.first else { return }
        if path.count == 1 {
            object[first] = value
            return
        }
        if let index = Int(path[1]) {
            var array = object[first] as? [Any] ?? []
            while array.count <= index { array.append([String: Any]()) }
            if path.count == 2 {
                if let value { array[index] = value }
            } else {
                var child = array[index] as? [String: Any] ?? [:]
                set(&child, Array(path.dropFirst(2)), value)
                array[index] = child
            }
            object[first] = array
            return
        }
        var child = object[first] as? [String: Any] ?? [:]
        set(&child, Array(path.dropFirst()), value)
        object[first] = child.isEmpty ? nil : child
    }

    /// Starting points for a new profile: RawlineMobile's list of types, in its order.
    static let templates: [(String, String)] = [
        ("SOCKS", #"{"type":"socks","server":"","server_port":1080}"#),
        ("HTTP", #"{"type":"http","server":"","server_port":8080}"#),
        ("Shadowsocks", #"{"type":"shadowsocks","server":"","server_port":8388,"method":"2022-blake3-aes-128-gcm","password":""}"#),
        ("ShadowsocksR", #"{"type":"shadowsocksr","server":"","server_port":8388,"method":"aes-256-cfb","password":"","protocol":"origin","obfs":"plain"}"#),
        ("VMess", #"{"type":"vmess","server":"","server_port":443,"uuid":"","security":"auto"}"#),
        ("VLESS", #"{"type":"vless","server":"","server_port":443,"uuid":"","tls":{"enabled":true}}"#),
        ("VLESS (Xray)", #"{"protocol":"vless","settings":{"address":"","port":443,"id":"","encryption":"none"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{}}}"#),
        ("Trojan", #"{"type":"trojan","server":"","server_port":443,"password":"","tls":{"enabled":true}}"#),
        ("Mieru", #"{"type":"mieru","server":"","server_port":443,"transport":"TCP","username":"","password":""}"#),
        ("Naïve", #"{"type":"naive","server":"","server_port":443,"username":"","password":"","tls":{"enabled":true}}"#),
        ("Hysteria2", #"{"type":"hysteria2","server":"","server_port":443,"password":"","tls":{"enabled":true}}"#),
        ("Hysteria", #"{"type":"hysteria","server":"","server_port":443,"up_mbps":50,"down_mbps":100,"auth_str":"","tls":{"enabled":true}}"#),
        ("TUIC", #"{"type":"tuic","server":"","server_port":443,"uuid":"","password":"","tls":{"enabled":true,"alpn":["h3"]}}"#),
        ("Juicity", #"{"type":"juicity","server":"","server_port":443,"uuid":"","password":"","tls":{"enabled":true}}"#),
        ("ShadowTLS", #"{"type":"shadowtls","server":"","server_port":443,"version":3,"password":"","tls":{"enabled":true}}"#),
        ("AnyTLS", #"{"type":"anytls","server":"","server_port":443,"password":"","tls":{"enabled":true}}"#),
        ("TrustTunnel", #"{"type":"trusttunnel","server":"","server_port":443,"username":"","password":"","tls":{"enabled":true}}"#),
        ("Snell", #"{"type":"snell","server":"","server_port":443,"psk":"","version":4}"#),
        ("SSH", #"{"type":"ssh","server":"","server_port":22,"user":"root"}"#),
        ("WireGuard", #"{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"","peers":[{"address":"","port":51820,"public_key":"","allowed_ips":["0.0.0.0/0","::/0"]}]}"#),
        ("MASQUE", #"{"type":"masque","server":"","server_port":443,"private_key":"","peer_public_key":"","address":["172.16.0.2/32"]}"#),
        ("MASQUE IP", #"{"type":"masque-client","server":"","server_port":443,"username":"","password":"","tls":{"enabled":true}}"#),
        ("OpenVPN", #"{"type":"openvpn-client","network":"udp","servers":[{"server":"","server_port":1194}],"username":"","password":"","tls":{}}"#),
        ("OpenConnect", #"{"type":"openconnect","server":"","username":"","password":""}"#),
        ("DNSTT / VayDNS", #"{"type":"dnstt","mode":"dnstt","domain":"","public_key":"","socks":{}}"#),
        ("MasterDNS", #"{"type":"masterdns","mode":"socks5","domain":[],"encryption_method":"xor","encryption_key":""}"#),
        ("IKEv2", #"{"type":"ikev2","server":"","server_port":500,"username":"","password":""}"#),
        ("L2TP/IPsec", #"{"type":"l2tp","server":"","server_port":500,"username":"","password":"","psk":""}"#),
        ("Прямое", #"{"type":"direct"}"#),
    ]

    static func pretty(_ json: String) -> String {
        guard let object = object(json),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
              let text = String(data: data, encoding: .utf8) else { return json }
        return text
    }
}
