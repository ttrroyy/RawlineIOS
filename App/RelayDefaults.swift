import RawlineCore
import SwiftUI

/// RawlineMobile's RelayImportDefaults («Режимы по умолчанию»): per relay protocol, what a profile takes when its
/// link names nothing. Stored as {"kind": {"key": value}} and handed to the core, which applies it while links
/// are parsed (rlios.SetRelayImportDefaults); stored profiles are never changed.
enum RelayDefaults {
    struct Option: Hashable {
        let value: AnyHashable
        let label: String
    }

    struct Field: Identifiable {
        let key: String
        let title: String
        let options: [Option]
        let builtin: AnyHashable
        var hint = ""
        var id: String { key }
    }

    struct RelayKind: Identifiable {
        let kind: String
        let title: String
        let fields: [Field]
        var id: String { kind }
    }

    private static let captcha = [Option(value: "auto", label: "Автоматически, с окном браузера при неудаче"), Option(value: "wv", label: "Окно браузера"),
                                  Option(value: "rjs", label: "Автоматически")]
    private static let srtp = [Option(value: "auto", label: "Автоматически"), Option(value: "wrap", label: "WRAP-SRTP"), Option(value: "dtls", label: "DTLS-SRTP")]
    private static let teams = [Option(value: false, label: "Аккаунт VK"), Option(value: "max", label: "Аккаунт MAX"),
                                Option(value: true, label: "VK Teams (без аккаунта)")]

    private static func numbers(_ key: String, _ title: String, _ values: [Int], _ builtin: Int, _ hint: String = "") -> Field {
        Field(key: key, title: title, options: values.map { Option(value: $0, label: String($0)) }, builtin: builtin, hint: hint)
    }

    /// The protocols and settings, as on Android (those the iOS transports take).
    /// A link of these protocols does not say which engine its server runs: the profile shows ??? and asks once.
    private static let ask = Option(value: "", label: "Спрашивать при подключении (???)")
    static let protocols: [RelayKind] = [
        RelayKind(kind: "qwdtt", title: "qWDTT", fields: [
            Field(key: "prefer_teams", title: "Вход", options: teams, builtin: true, hint: "Для ссылок без хешей звонков"),
            Field(key: "mode", title: "Режим туннеля", options: [Option(value: "wg", label: "WG"), Option(value: "raw", label: "RAW")], builtin: "wg"),
            Field(key: "turn_tcp", title: "Транспорт TURN", options: [Option(value: false, label: "UDP"), Option(value: true, label: "TCP")], builtin: true),
            Field(key: "captcha_mode", title: "Обработка капчи", options: captcha, builtin: "auto"),
            Field(key: "obfs", title: "Обфускация", options: [Option(value: "audio", label: "Аудио"), Option(value: "video", label: "Видео"), Option(value: "unified", label: "Аудио + видео")], builtin: "audio"),
            Field(key: "go_dns", title: "DNS для VK", options: [
                Option(value: "yandex", label: "Яндекс"), Option(value: "cloudflare", label: "Cloudflare"), Option(value: "google", label: "Google"),
                Option(value: "doh-yandex", label: "DoH Яндекс"), Option(value: "doh-cloudflare", label: "DoH Cloudflare"),
                Option(value: "doh-google", label: "DoH Google"), Option(value: "operator", label: "DNS оператора"),
            ], builtin: "yandex"),
            numbers("workers", "Потоки", [9, 18, 27, 36, 45, 54], 9, "С одним хешем или VK Teams — не больше 27"),
        ]),
        RelayKind(kind: "wdttplus", title: "TARVIS (WDTT Plus)", fields: [
            Field(key: "prefer_teams", title: "Вход", options: teams, builtin: true, hint: "Для ссылок без хешей звонков"),
            Field(key: "engine", title: "Движок", options: [ask, Option(value: "qwdtt", label: "qWDTT"), Option(value: "wdttplus", label: "TARVIS (WDTT Plus)")], builtin: "", hint: "Для ссылок wdtt:// старого формата"),
            Field(key: "mode", title: "Режим qWDTT", options: [Option(value: "wg", label: "WG"), Option(value: "raw", label: "RAW")], builtin: "wg", hint: "Когда профиль работает на движке qWDTT"),
            Field(key: "captcha_mode", title: "Обработка капчи", options: captcha, builtin: "auto"),
            Field(key: "tcp_only", title: "Транспорт", options: [Option(value: false, label: "UDP и TCP"), Option(value: true, label: "Только TURN/TLS, TCP и MASQUE HTTP/2")], builtin: false),
            Field(key: "vkcalls_preflight", title: "Проверка VK Calls", options: [Option(value: true, label: "Перед подключением"), Option(value: false, label: "Не проверять")], builtin: true),
            Field(key: "fingerprint", title: "Отпечаток TLS", options: [
                Option(value: "firefox", label: "Firefox"), Option(value: "chrome", label: "Chrome"), Option(value: "safari", label: "Safari"),
                Option(value: "ios", label: "iOS"), Option(value: "android", label: "Android"), Option(value: "random", label: "Случайный"),
            ], builtin: "firefox"),
            Field(key: "rt_masque", title: "Резерв WARP MASQUE", options: [Option(value: false, label: "Выключен"), Option(value: true, label: "Включён (принимаю условия Cloudflare)")], builtin: false),
            numbers("workers", "Потоки", [9, 18, 27, 36, 54, 72, 108], 18, "Предел сервера действует всегда"),
        ]),
        RelayKind(kind: "mrtt", title: "MRTT", fields: [
            Field(key: "provider", title: "Вход", options: [Option(value: "vk", label: "Аккаунт VK"), Option(value: "max", label: "Аккаунт MAX"),
                                                         Option(value: "teams", label: "VK Teams (без аккаунта)")], builtin: "teams",
                  hint: "Если ссылка не называет сервис и не несёт привязку"),
            Field(key: "turn_transport", title: "Транспорт TURN", options: [Option(value: "udp", label: "UDP"), Option(value: "tcp", label: "TCP")], builtin: "udp"),
            Field(key: "srtp_mode", title: "Режим SRTP", options: srtp, builtin: "auto"),
            numbers("workers", "Потоки", [3, 6, 9, 12, 18, 24, 36, 50, 100], 9),
        ]),
        RelayKind(kind: "csqtt", title: "CSQTT", fields: [
            Field(key: "prefer_teams", title: "Вход", options: teams, builtin: true, hint: "Для ссылок без хешей звонков"),
            Field(key: "turn_transport", title: "Транспорт TURN", options: [Option(value: "udp", label: "UDP"), Option(value: "tcp_tls", label: "TCP/TLS")], builtin: "udp"),
            Field(key: "srtp_mode", title: "Режим SRTP", options: srtp, builtin: "auto"),
            Field(key: "obfs", title: "Обфускация", options: [Option(value: "unified", label: "Аудио + видео"), Option(value: "audio", label: "Аудио"), Option(value: "video", label: "Видео")], builtin: "unified"),
            Field(key: "captcha_mode", title: "Обработка капчи", options: captcha, builtin: "auto"),
            Field(key: "fingerprint", title: "Отпечаток TLS", options: [
                Option(value: "firefox", label: "Firefox"), Option(value: "chrome", label: "Chrome"), Option(value: "safari", label: "Safari"),
                Option(value: "edge", label: "Edge"), Option(value: "opera", label: "Opera"),
            ], builtin: "firefox"),
            Field(key: "csqtt_version", title: "Движок", options: [ask, Option(value: "2.5.0", label: "CSQTT 2.5.0"), Option(value: "2.1.9", label: "CSQTT 2.1.9"),
                                                                 Option(value: "3.0.0", label: "csqttr 3.1"), Option(value: "2.5.3", label: "csqttr 2.5.3"),
                                                                 Option(value: "2.6.0", label: "Sanity")], builtin: "", hint: "Если ссылка не называет движок"),
            numbers("workers", "Потоки", [5, 10, 20, 30, 40, 50, 100], 10),
            Field(key: "dpi_split", title: "Дробление TCP/TLS", options: [Option(value: "off", label: "Выключено"), Option(value: "light", label: "Лёгкое"),
                                                                       Option(value: "medium", label: "Среднее"), Option(value: "heavy", label: "Сильное")],
                  builtin: "off", hint: "Для движка Sanity с транспортом TCP/TLS"),
        ]),
        // The mode, the bond and the obfuscation must match the server: its link names them, so they are not offered here.
        RelayKind(kind: "freeturn", title: "FreeTurn", fields: [
            Field(key: "prefer_teams", title: "Вход", options: teams, builtin: true),
            Field(key: "relay_transport", title: "Транспорт TURN", options: [Option(value: "tcp", label: "TCP/TLS"), Option(value: "udp", label: "UDP")], builtin: "tcp"),
            numbers("threads", "Потоки", [4, 8, 12, 16, 24, 32, 48, 64], 12),
            numbers("streams_per_cred", "Потоков на учётку", [4, 6, 8, 10, 12, 16, 24], 12),
            Field(key: "dns_mode", title: "DNS клиента", options: [Option(value: "auto", label: "Автоматически"), Option(value: "plain", label: "UDP/53"),
                                                                 Option(value: "doh", label: "DNS-over-HTTPS")], builtin: "auto"),
        ]),
        // The service and the channel come from the room itself; these are what a link may leave out.
        RelayKind(kind: "olcrtc", title: "olcRTC", fields: [
            Field(key: "dns", title: "DNS", options: [Option(value: "8.8.8.8:53", label: "Google (8.8.8.8)"), Option(value: "1.1.1.1:53", label: "Cloudflare (1.1.1.1)"),
                                                    Option(value: "77.88.8.8:53", label: "Яндекс (77.88.8.8)"), Option(value: "9.9.9.9:53", label: "Quad9 (9.9.9.9)")], builtin: "8.8.8.8:53"),
            numbers("vp8-fps", "VP8: кадров/с", [15, 24, 30, 45, 60, 90, 120], 60, "Комнаты VK Teams и Calls, MTS Link и DION"),
            numbers("vp8-batch", "VP8: кадров в пакете", [8, 16, 32, 48, 64], 64),
            numbers("fps", "SEI: кадров/с", [15, 24, 30, 45, 60, 90, 120], 30),
            numbers("batch", "SEI: кадров в пакете", [8, 16, 32, 48, 64], 64),
        ]),
    ]

    private static let key = "relayImportDefaults"

    static func stored() -> [String: [String: Any]] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: [String: Any]] else { return [:] }
        return object
    }

    static func value(_ kind: String, _ field: Field) -> AnyHashable {
        // JSON gives NSNumber for flags: read each value as the type the field holds before comparing.
        let raw = stored()[kind]?[field.key]
        let v: AnyHashable?
        if field.builtin.base is Bool { v = (raw as? Bool).map(AnyHashable.init) ?? (raw as? String).map(AnyHashable.init) }
        else if field.builtin.base is Int { v = (raw as? Int).map(AnyHashable.init) } else { v = (raw as? String).map(AnyHashable.init) }
        if let v, let hit = field.options.first(where: { $0.value == v }) { return hit.value }
        return field.builtin
    }

    static func set(_ kind: String, _ field: Field, _ value: AnyHashable) {
        var all = stored()
        var set = all[kind] ?? [:]
        set[field.key] = value == field.builtin ? nil : value.base
        all[kind] = set.isEmpty ? nil : set
        if let data = try? JSONSerialization.data(withJSONObject: all) { UserDefaults.standard.set(data, forKey: key) }
        apply()
    }

    /// Hands the choices to the core; called at launch and after each change.
    static func apply() {
        let data = (try? JSONSerialization.data(withJSONObject: stored())) ?? Data("{}".utf8)
        var error: NSError?
        _ = RliosSetRelayImportDefaults(String(decoding: data, as: UTF8.self), &error)
    }

    static func summary(_ protocol: RelayKind) -> String {
        let parts = `protocol`.fields.compactMap { field -> String? in
            let current = value(`protocol`.kind, field)
            guard current != field.builtin, let option = field.options.first(where: { $0.value == current }) else { return nil }
            return shown(field.title) + ": " + shown(option.label)
        }
        return parts.isEmpty ? String(localized: "Стандартные параметры") : parts.joined(separator: " · ")
    }

    /// The texts of the list above in the app's language.
    static func shown(_ text: String) -> String { text.isEmpty ? text : String(localized: String.LocalizationValue(text)) }
}

struct RelayDefaultsView: View {
    @State private var tick = 0

    var body: some View {
        Form {
            Section {
                ForEach(RelayDefaults.protocols) { proto in
                    NavigationLink {
                        RelayProtocolDefaultsView(proto: proto).onDisappear { tick += 1 }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(RelayDefaults.shown(proto.title))
                            Text(RelayDefaults.summary(proto)).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        }
                    }
                }
            } footer: {
                Text("Эти параметры получает профиль ретранслятора, если его ссылка или подписка их не называет. Уже сохранённые профили не меняются.")
            }.mobileRow()
        }
        .id(tick)
        .mobileForm()
        .navigationTitle("Режимы по умолчанию")
    }
}

struct RelayProtocolDefaultsView: View {
    let proto: RelayDefaults.RelayKind
    @State private var values: [String: AnyHashable] = [:]

    var body: some View {
        Form {
            ForEach(proto.fields) { field in
                section(field)
            }
        }
        .mobileForm()
        .navigationTitle(RelayDefaults.shown(proto.title))
    }

    private func binding(_ field: RelayDefaults.Field) -> Binding<AnyHashable> {
        Binding(
            get: { values[field.key] ?? RelayDefaults.value(proto.kind, field) },
            set: { (new: AnyHashable) in
                values[field.key] = new
                RelayDefaults.set(proto.kind, field, new)
            })
    }

    private func section(_ field: RelayDefaults.Field) -> some View {
        Section {
            ChoiceRow(Text(RelayDefaults.shown(field.title)), selection: binding(field),
                      options: field.options.map { (option: RelayDefaults.Option) in (Text(RelayDefaults.shown(option.label)), option.value) })
        } footer: {
            Text(RelayDefaults.shown(field.hint))
        }
        .mobileRow()
    }
}
