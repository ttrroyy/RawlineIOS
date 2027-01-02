import RawlineCore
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
                        ForEach(fields, id: \.key) { field in
                            if screen == "wireguard", field.key == "i1" {
                                QuicSignatureRow(fill: sign)
                                AwgAutoTuneRow(text: $text)
                                AwgTemplatesRow(text: $text)
                            }
                            row(field, object, screen)
                            if screen == "wireguard", field.key == "dns" {
                                DnsPresetsRow(text: $text)
                            }
                        }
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
            Toggle(isOn: Binding(
                get: { (current as? Bool) ?? (fallback == "true") },
                set: { (on: Bool) in write(on ? true : (fallback == "true" ? false : nil)) })) {
                if field.key == "detour_handshake_only" {
                    PrefLabel(title: field.title, summary: String(localized: "Для цепочки «сервер → WARP»: сайты видят регион сервера, а трафик идёт напрямую. Нужен HTTP/3"), lines: nil)
                } else {
                    Text(field.title)
                }
            }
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
        store(object)
    }

    /// I1 to I5 at once: the packets it has no more of leave their fields empty.
    private func sign(_ packets: [String]) {
        guard var object = Self.object(text), object["amnezia_wg"] != nil else { return }
        for i in 0..<5 { Self.set(&object, ["amnezia_wg", "i\(i + 1)"], packets.indices.contains(i) ? packets[i] : nil) }
        store(object)
    }

    private func store(_ object: [String: Any]) {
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
        ("Sudoku", #"{"type":"sudoku","server":"","server_port":443,"private_key":"","server_public_key":""}"#),
        ("SSH", #"{"type":"ssh","server":"","server_port":22,"user":"root"}"#),
        ("WireGuard", #"{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"","peers":[{"address":"","port":51820,"public_key":"","allowed_ips":["0.0.0.0/0","::/0"]}]}"#),
        ("MASQUE", #"{"type":"masque","server":"","server_port":443,"private_key":"","peer_public_key":"","address":["172.16.0.2/32"]}"#),
        ("MASQUE IP", #"{"type":"masque-client","server":"","server_port":443,"username":"","password":"","tls":{"enabled":true}}"#),
        ("OpenVPN", #"{"type":"openvpn-client","network":"udp","servers":[{"server":"","server_port":1194}],"username":"","password":"","tls":{}}"#),
        ("OpenConnect", #"{"type":"openconnect","server":"","username":"","password":""}"#),
        ("DNSTT / VayDNS", #"{"type":"dnstt","mode":"dnstt","domain":"","public_key":"","socks":{}}"#),
        ("MasterDNS", #"{"type":"masterdns","mode":"socks5","domain":[],"encryption_method":"xor","encryption_key":""}"#),
        ("IKEv2", #"{"type":"ikev2","server":"","server_port":500,"username":"","password":""}"#),
        ("L2TP, L2TP/IPsec", #"{"type":"l2tp","server":"","server_port":1701,"username":"","password":"","psk":""}"#),
        ("Обход DPI", #"{"type":"dpi","engine":"zapret2","driver":true}"#),
        ("Прямое", #"{"type":"direct"}"#),
    ]

    static func pretty(_ json: String) -> String {
        guard let object = object(json),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
              let text = String(data: data, encoding: .utf8) else { return json }
        return text
    }
}

/// RawlineMobile's amneziaQuicSignature: a browser's first QUIC packets to a domain, made here, as AmneziaWG's I1 to I5.
private struct QuicSignatureRow: View {
    /// Offered again next time.
    private static var lastDomain = ""
    let fill: ([String]) -> Void
    @State private var asking = false
    @State private var domain = ""
    @State private var running = false
    @State private var failed = false
    @State private var problem = ""

    var body: some View {
        Button {
            domain = Self.lastDomain
            asking = true
        } label: {
            PrefLabel(title: String(localized: "Создать подпись QUIC"), summary: running ? String(localized: "Создание…")
                : String(localized: "Заполняет I1–I5 первыми пакетами QUIC, которые браузер отправил бы на указанный домен, чтобы рукопожатие выглядело как HTTP/3-соединение с ним. Создаётся на телефоне, ничего не отправляется."),
                lines: nil)
        }
        .buttonStyle(.plain)
        .disabled(running)
        .alert("Подпись QUIC", isPresented: $asking) {
            TextField("Имитируемый домен", text: $domain)
                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
            Button("Отмена", role: .cancel) {}
            Button("OK", action: make)
        }
        .alert("Не удалось создать подпись QUIC", isPresented: $failed) {
            Button("OK") {}
        } message: { Text(verbatim: problem) }
    }

    private func make() {
        let name = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        Self.lastDomain = name
        running = true
        Task {
            let (json, error) = await Task.detached { () -> (String, String?) in
                var error: NSError?
                let json = RliosQuicSignature(name, &error)
                return (json, error?.localizedDescription)
            }.value
            running = false
            let packets = (try? JSONDecoder().decode([String].self, from: Data(json.utf8))) ?? []
            if error == nil, !packets.isEmpty { fill(packets) } else { (problem, failed) = (error ?? String(localized: "Ядро вернуло недопустимую подпись QUIC."), true) }
        }
    }
}

/// Separate button to sweep client-side AmneziaWG presets (Jc/Jmin/Jmax + I1-I5) without touching S1-S4 or H1-H4.
private struct AwgAutoTuneRow: View {
    private struct Preset { let name: String; let jc: Int; let jmin: Int; let jmax: Int; let packets: [String] }
    @EnvironmentObject private var store: ProfileStore
    @Binding var text: String
    @State private var running = false
    @State private var status = ""
    @State private var alertTitle = ""
    @State private var alertMessage = ""
    @State private var showingAlert = false

    var body: some View {
        Button(action: run) {
            PrefLabel(title: String(localized: "Подобрать маскировку AWG"),
                      summary: running ? status : String(localized: "Перебирает клиентские пресеты (QUIC, QUIC+, DNS, STUN, Random), не меняя S1–S4 и H1–H4."),
                      lines: nil)
        }
        .buttonStyle(.plain)
        .disabled(running)
        .alert(alertTitle, isPresented: $showingAlert) { Button("OK") {} } message: { Text(verbatim: alertMessage) }
    }

    private func run() {
        guard let base = ProfileFormFields.object(text),
              let priv = base["private_key"] as? String, !priv.trimmingCharacters(in: .whitespaces).isEmpty,
              let peer = (base["peers"] as? [[String: Any]])?.first,
              let pub = peer["public_key"] as? String, !pub.trimmingCharacters(in: .whitespaces).isEmpty,
              let addr = peer["address"] as? String, !addr.trimmingCharacters(in: .whitespaces).isEmpty,
              let port = peer["port"] as? Int, port > 0
        else {
            alertTitle = String(localized: "Подбор маскировки AWG")
            alertMessage = String(localized: "Сначала заполните ключи и адрес сервера в основных настройках WireGuard.")
            showingAlert = true
            return
        }
        running = true
        status = String(localized: "Подготовка пресетов…")
        Task {
            defer { running = false; status = "" }
            let quicPackets = await Task.detached { () -> [String] in
                var err: NSError?
                let json = RliosQuicSignature("www.cloudflare.com", &err)
                guard err == nil else { return [] }
                return (try? JSONDecoder().decode([String].self, from: Data(json.utf8))) ?? []
            }.value
            var presets: [Preset] = []
            if !quicPackets.isEmpty {
                presets.append(Preset(name: "QUIC", jc: 4, jmin: 40, jmax: 70, packets: quicPackets))
                presets.append(Preset(name: "QUIC+", jc: 6, jmin: 50, jmax: 150, packets: quicPackets))
            }
            presets.append(Preset(name: "DNS", jc: 4, jmin: 40, jmax: 80, packets: ["<r 2><b 0x01000001000000000000037777770a636c6f7564666c61726503636f6d0000010001>"]))
            presets.append(Preset(name: "STUN", jc: 5, jmin: 40, jmax: 100, packets: ["<b 0x000100002112a442><r 12>"]))
            presets.append(Preset(name: "Random", jc: 8, jmin: 64, jmax: 256, packets: []))

            for preset in presets {
                status = String(localized: "Проверяю \(preset.name)…")
                var candidate = base
                var awg = (candidate["amnezia_wg"] as? [String: Any]) ?? [:]
                awg["jc"] = preset.jc
                awg["jmin"] = preset.jmin
                awg["jmax"] = preset.jmax
                for i in 0..<5 {
                    if preset.packets.indices.contains(i) { awg["i\(i + 1)"] = preset.packets[i] }
                    else { awg.removeValue(forKey: "i\(i + 1)") }
                }
                candidate["amnezia_wg"] = awg
                let wrapped: [String: Any] = ["name": "AWG", "type": "wireguard", "outbound": candidate]
                guard let data = try? JSONSerialization.data(withJSONObject: wrapped) else { continue }
                let outcome = await WarpCheck.run(String(decoding: data, as: UTF8.self), through: nil, settings: store.settings)
                if case .connected(let ms) = outcome {
                    if let outData = try? JSONSerialization.data(withJSONObject: candidate, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) {
                        text = String(decoding: outData, as: UTF8.self)
                    }
                    alertTitle = String(localized: "Подбор маскировки AWG")
                    alertMessage = String(localized: "Подошёл вариант \(preset.name) (\(ms) мс). Параметры Jc/Jmin/Jmax и I1–I5 заполнены.")
                    showingAlert = true
                    return
                }
                if outcome == .busy {
                    alertTitle = String(localized: "Подбор маскировки AWG")
                    alertMessage = String(localized: "Сессия занята активным туннелем. Отключите VPN и повторите.")
                    showingAlert = true
                    return
                }
            }
            alertTitle = String(localized: "Подбор маскировки AWG")
            alertMessage = String(localized: "Ни один клиентский пресет (QUIC, QUIC+, DNS, STUN, Random) не подключился. Возможно, в сети полностью закрыт UDP – попробуйте WARP MASQUE или другой адрес.")
            showingAlert = true
        }
    }
}

/// Reusable saved AmneziaWG Jc/Jmin/Jmax + I1-I5 templates in 1 tap.
private struct AwgTemplatesRow: View {
    struct Template: Codable, Identifiable {
        var id: String { name }
        let name: String
        let jc: Int
        let jmin: Int
        let jmax: Int
        let packets: [String]
    }
    @Binding var text: String
    @AppStorage("awg-templates") private var stored = ""
    @State private var askingName = false
    @State private var newName = ""

    private var templates: [Template] {
        guard let data = stored.data(using: .utf8),
              let list = try? JSONDecoder().decode([Template].self, from: data)
        else { return [] }
        return list
    }

    var body: some View {
        Menu {
            Button("Сохранить текущие как шаблон…") {
                newName = ""
                askingName = true
            }
            if !templates.isEmpty {
                Divider()
                ForEach(templates) { tpl in
                    Button("\(tpl.name) (Jc=\(tpl.jc), \(tpl.jmin)–\(tpl.jmax))") { apply(tpl) }
                }
                Menu("Удалить шаблон") {
                    ForEach(templates) { tpl in
                        Button(tpl.name, role: .destructive) { remove(tpl.name) }
                    }
                }
            }
        } label: {
            PrefLabel(title: String(localized: "Шаблоны AWG"),
                      summary: templates.isEmpty
                        ? String(localized: "Сохраните свои Jc/Jmin/Jmax и I1–I5 для быстрого выбора")
                        : String(localized: "Сохранённых шаблонов: \(templates.count)"),
                      lines: nil)
        }
        .alert("Сохранить шаблон AWG", isPresented: $askingName) {
            TextField("Название шаблона", text: $newName)
            Button("Сохранить") { saveCurrent(newName) }
            Button("Отмена", role: .cancel) {}
        }
    }

    private func saveCurrent(_ rawName: String) {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, let obj = ProfileFormFields.object(text) else { return }
        let awg = (obj["amnezia_wg"] as? [String: Any]) ?? [:]
        let packets = (1...5).map { (awg["i\($0)"] as? String) ?? "" }
        let tpl = Template(name: name, jc: awg["jc"] as? Int ?? 0, jmin: awg["jmin"] as? Int ?? 0, jmax: awg["jmax"] as? Int ?? 0, packets: packets)
        var list = templates.filter { $0.name != name }
        list.append(tpl)
        if let data = try? JSONEncoder().encode(list) { stored = String(decoding: data, as: UTF8.self) }
    }

    private func remove(_ name: String) {
        let list = templates.filter { $0.name != name }
        if let data = try? JSONEncoder().encode(list) { stored = String(decoding: data, as: UTF8.self) }
    }

    private func apply(_ tpl: Template) {
        guard var obj = ProfileFormFields.object(text) else { return }
        var awg = (obj["amnezia_wg"] as? [String: Any]) ?? [:]
        awg["jc"] = tpl.jc
        awg["jmin"] = tpl.jmin
        awg["jmax"] = tpl.jmax
        for i in 0..<5 {
            if tpl.packets.indices.contains(i), !tpl.packets[i].isEmpty { awg["i\(i + 1)"] = tpl.packets[i] }
            else { awg.removeValue(forKey: "i\(i + 1)") }
        }
        obj["amnezia_wg"] = awg
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) {
            text = String(decoding: data, as: UTF8.self)
        }
    }
}

/// Quick DNS presets (IP + DoH) for WireGuard / WARP profiles.
private struct DnsPresetsRow: View {
    @Binding var text: String
    private static let presets: [(label: String, values: [String])] = [
        ("Cloudflare (IP)", ["1.1.1.1", "1.0.0.1"]),
        ("Cloudflare (DoH)", ["https://cloudflare-dns.com/dns-query"]),
        ("Google (IP)", ["8.8.8.8", "8.8.4.4"]),
        ("Google (DoH)", ["https://dns.google/dns-query"]),
        ("Quad9 (IP)", ["9.9.9.9", "149.112.112.112"]),
        ("Quad9 (DoH)", ["https://dns.quad9.net/dns-query"]),
        ("AdGuard (IP)", ["94.140.14.14", "94.140.15.15"]),
        ("AdGuard (DoH)", ["https://dns.adguard-dns.com/dns-query"]),
    ]

    var body: some View {
        Menu {
            ForEach(Self.presets, id: \.label) { preset in
                Button(preset.label) {
                    guard var obj = ProfileFormFields.object(text) else { return }
                    obj["dns"] = preset.values
                    if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) {
                        text = String(decoding: data, as: UTF8.self)
                    }
                }
            }
        } label: {
            PrefLabel(title: String(localized: "Пресеты DNS"),
                      summary: String(localized: "Cloudflare, Google, Quad9, AdGuard (IP и DoH)"),
                      lines: nil)
        }
    }
}
