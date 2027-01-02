import SwiftUI

/// RawlineMobile's NativeTransportSettingsActivity over a native transport's settings: the fields its
/// `order` lists for the type, with its Russian labels and menus. Settings the screen has no field
/// for (bindings, carrier lists) stay as they are and are edited as JSON.
enum NativeForms {
    /// One editable setting: its dotted path in the carrier JSON.
    struct Field: Hashable {
        let path: String
        var key: String { path.split(separator: ".").last.map(String.init) ?? path }
    }

    static let order: [String: [String]] = [
        "qwdtt": ["name", "peer", "server", "server_port", "mode", "password", "raw_port", "direct_port", "diag_key", "workers", "turn_tcp",
                  "custom_turn_ips", "obfs", "go_dns", "device_id"],
        "mrtt": ["name", "peer", "server", "server_port", "password", "provider", "use_server", "workers", "turn_transport", "srtp_mode", "custom_turn_ips"],
        "csqtt": ["name", "peer", "server", "server_port", "csqtt_version", "password", "workers", "turn_transport", "dpi_split", "srtp_mode", "obfs", "fingerprint",
                  "client_ids", "custom_turn_ips", "device_id"],
        "wdttplus": ["name", "peer", "server", "server_port", "engine", "mode", "raw_port", "wg_port", "local_port", "password", "workers", "tcp_only",
                     "turn_sni", "rt_masque", "rt_masque_server_bootstrap", "device_id"],
        "openflux": ["name", "secret"] + ["yandex", "vyandex", "boards", "mailru", "cupsonline", "avito", "telemost", "direct"].map { "transport_" + $0 } + ["context"],
        "dnstt": ["name", "domain", "pubkey", "resolvers"] + backend,
        "vaydns": ["name", "domain", "pubkey", "resolvers", "record_type", "dnstt_compat", "clientid_size", "idle_timeout", "keepalive"] + backend,
        "slipstream": ["name", "domain", "cert", "resolvers", "authoritative", "congestion_control", "keep_alive_interval"] + backend,
        "masterdns": ["name", "domain", "mkey", "encryption", "cotten.configPreset", "resolvers"],
        "cottendns": ["name", "domain", "mkey", "encryption", "cotten.configPreset", "resolvers"],
        "soar": ["name", "domain", "pubkey", "resolvers", "soar.discovery", "soar.country"],
        "sstp": ["name", "server", "server_port", "username", "password", "sni", "allow_insecure", "use_server_dns"],
        "l2tp": ["name", "server", "server_port", "username", "password", "psk"],
        "ikev2": ["name", "server", "server_port", "username", "password", "psk", "local_id", "remote_id", "ca"],
        "freeturn": ["name", "server", "server_port", "provider", "links", "wg_config", "tunnel_mode", "bond", "relay_transport", "threads",
                     "streams_per_cred", "obf_profile", "obf_key", "obf_timing", "client_id", "dns_mode", "dns_servers", "turn_host"],
        "openfluxkey": ["name", "transport", "doc_url", "doc_urls", "max_uid", "max_token", "dion_guests", "ok_auth_token", "key_token", "e2e_encryption"],
        "aivpn": ["name", "key", "mask", "polymorphic", "adaptive_level", "dns"],
        "s3bypass": ["name"] + ["endpoint", "region", "bucket", "prefix", "sessionsDir", "accessKey", "secretKey"].map { "settings.storage." + $0 }
            + ["pollIntervalMs", "writeIntervalMs", "idleTimeoutSec", "maxFileSizeBytes"].map { "settings.tuning." + $0 },
    ]
    /// What the screen shows for a setting the profile does not name. The core fills the native transports' own
    /// (rlios.CarrierEditable); these profiles are plain outbounds.
    static let defaults: [String: [String: AnyHashable]] = [
        "l2tp": ["psk": ""],
        "ikev2": ["psk": "", "local_id": "", "remote_id": "", "ca": ""],
        "s3bypass": ["settings.storage.endpoint": "", "settings.storage.region": "", "settings.storage.bucket": "", "settings.storage.prefix": "",
                     "settings.storage.accessKey": "", "settings.storage.secretKey": "", "settings.storage.sessionsDir": "sessions",
                     "settings.tuning.pollIntervalMs": 100, "settings.tuning.writeIntervalMs": 80, "settings.tuning.idleTimeoutSec": 3600,
                     "settings.tuning.maxFileSizeBytes": 16_777_216],
    ]

    /// The screen of an editor JSON; nil for the protocols that have a screen of their own (ProtocolForms).
    static func kind(of object: [String: Any], native: Bool) -> String? {
        if object["protocol"] as? String == "fedarisha" { return "s3bypass" }
        guard let type = object["type"] as? String else { return nil }
        return native || defaults[type] != nil ? type : nil
    }

    static func value(_ path: String, type: String, object: [String: Any]) -> Any? {
        ProfileFormFields.value(object, path) ?? defaults[type]?[path]?.base
    }

    private static let backend = ["backend.type", "backend.user", "backend.password", "backend.pk", "backend.method"]
    /// RawlineMobile's words under WDTT Plus's switches; no WDTT Plus server's SSH access is saved here.
    static let wdttPlusSummaries = [
        "tcp_only": "Отключить внешний UDP и использовать TCP/TLS",
        "rt_masque": "Резерв через Cloudflare. При первом включении потребуется регистрация Cloudflare",
        "rt_masque_server_bootstrap": "Для других устройств с сохранённым SSH-доступом к серверу. На iOS регистрация идёт напрямую",
    ]
    /// olcRTC and the rest (the activity's `else` branch).
    private static let other = ["name", "provider", "transport", "room", "key", "token", "channel", "dns", "device_id"]
        + ["vp8-fps", "vp8-batch", "fps", "batch", "frag", "ack-ms", "video-w", "video-h", "video-fps", "video-qr-size", "video-tile-module",
           "video-tile-rs", "video-codec", "video-qr-recovery"].map { "options." + $0 }

    static let labels: [String: String] = [
        "tag": "Название", "name": "Название", "server": "Адрес сервера", "peer": "Адрес сервера",
        "server_port": "Порт сервера", "password": "Пароль", "hashes": "Хэши VK",
        "hash_source": "Источник хешей", "workers": "Воркеры", "turn_tcp": "Транспорт TURN", "mode": "Режим",
        "turn_transport": "Транспорт TURN", "srtp_mode": "Режим SRTP", "fingerprint": "TLS-профиль VK",
        "client_ids": "Client ID VK", "custom_turn_ips": "Серверы TURN", "vk_access_token": "VK access token",
        "direct_port": "Порт Direct", "diag_key": "Ключ диагностики", "raw_port": "Порт RAW", "engine": "Движок",
        "csqtt_version": "Движок", "wg_port": "Порт WG", "local_port": "Локальный порт", "obfs": "Маскировка", "go_dns": "DNS VK",
        "dpi_split": "Дробление TCP/TLS",
        "device_id": "Идентификатор устройства", "vk_anon_path": "Авторизация VK", "captcha_mode": "Режим капчи",
        "tcp_only": "TCP/TLS", "turn_sni": "Внешний SNI", "rt_masque": "Резерв MASQUE", "rt_masque_server_bootstrap": "Регистрация MASQUE по SSH",
        "transport_yandex": "Документ Яндекс", "transport_mailru": "Документ Mail.ru", "transport_cupsonline": "Документ Cups.online",
        "transport_vyandex": "Документ Яндекс (Volga)", "transport_boards": "Доска Яндекс", "transport_telemost": "Конференция Телемост",
        "transport_avito": "Комната Авито", "transport_direct": "Сервер (адрес:порт)",
        "secret": "Секрет", "context": "Контекст", "codec": "Кодек",
        "provider": "Сервис", "transport": "Транспорт", "room": "Комната / ссылка",
        "key": "Ключ (64 HEX)", "token": "Токен сервиса", "channel": "Канал комнаты", "dns": "DNS",
        "vp8-fps": "VP8: кадров/с", "vp8-batch": "VP8: кадров в пакете", "fps": "SEI: кадров/с", "batch": "SEI: кадров в пакете",
        "frag": "SEI: размер фрагмента", "ack-ms": "SEI: ожидание ACK, мс", "video-w": "Видео: ширина", "video-h": "Видео: высота",
        "video-fps": "Видео: кадров/с", "video-qr-size": "QR: размер фрагмента (0 — авто)", "video-tile-module": "Tile: размер модуля",
        "video-tile-rs": "Tile: восстановление, %", "video-codec": "Кодек видео", "video-qr-recovery": "Восстановление QR",
        "domain": "Домен туннеля", "pubkey": "Публичный ключ сервера", "server_public_key": "Публичный ключ сервера", "resolvers": "DNS-резолверы",
        "record_type": "Тип DNS-записи", "dnstt_compat": "Совместимость с DNSTT", "clientid_size": "Размер ClientID, байт",
        "idle_timeout": "Тайм-аут простоя", "keepalive": "Интервал keepalive", "cert": "Сертификат сервера (PEM)",
        "authoritative": "Резолвер — авторитетный сервер", "congestion_control": "Управление перегрузкой",
        "keep_alive_interval": "Keepalive QUIC, мс", "mkey": "Ключ шифрования", "encryption": "Шифрование", "configPreset": "Пресет CottenDNS",
        "discovery": "Искать рабочие резолверы страны", "country": "Страна сети", "use_server_dns": "DNS сервера",
        "links": "Ссылки на звонки VK", "wg_config": "Конфигурация WireGuard или AmneziaWG (пусто: свой VPN-профиль в цепочке)", "tunnel_mode": "Режим",
        "bond": "Объединять сессии (bond)", "relay_transport": "Транспорт до TURN", "threads": "Потоки", "streams_per_cred": "Потоков на учётку",
        "obf_profile": "Обфускация", "obf_key": "Ключ обфускации (64 HEX)", "obf_timing": "Задержка обфускации, мс", "client_id": "Client ID",
        "dns_mode": "DNS клиента", "dns_servers": "DNS-серверы клиента", "turn_host": "TURN-сервер (необязательно)",
        "type": "Сервис на сервере", "user": "Логин", "username": "Имя пользователя", "sni": "SNI (Server Name)",
        "allow_insecure": "Разрешить недоверенный сертификат", "pk": "Приватный ключ SSH", "method": "Метод шифрования",
        "endpoint": "Адрес хранилища (endpoint)", "region": "Регион", "bucket": "Корзина (bucket)", "prefix": "Префикс",
        "sessionsDir": "Каталог сессий", "accessKey": "Access Key", "secretKey": "Secret Key",
        "pollIntervalMs": "Опрос хранилища, мс", "writeIntervalMs": "Запись в хранилище, мс",
        "idleTimeoutSec": "Тайм-аут простоя, с", "maxFileSizeBytes": "Наибольший объект, байт",
        "doc_url": "Ссылка на документ или доску", "key_token": "Ключ доступа", "e2e_encryption": "Сквозное шифрование ключом",
        "doc_urls": "Ссылки на документы (по одной в строке, минимум две)", "max_uid": "ID собеседника MAX", "max_token": "Токен аккаунта MAX",
        "dion_guests": "Гостей в комнате DION", "ok_auth_token": "Токен или cookies Одноклассников (необязательно)",
        "mask": "Маска трафика", "polymorphic": "Полиморфная маска на основе выбранной", "adaptive_level": "Уровень адаптации",
        "use_server": "Аккаунт сервера", "mtu": "MTU", "psk": "Общий ключ (PSK)", "local_id": "Локальный ID", "remote_id": "Удалённый ID", "ca": "Сертификат CA",
    ]

    static let secrets: Set<String> = ["password", "key", "token", "mkey", "obf_key", "secretKey", "accessKey", "max_token", "ok_auth_token", "key_token",
                                       "vk_access_token", "psk", "pk", "secret", "diag_key"]
    static let multiline: Set<String> = ["resolvers", "doc_urls", "links", "wg_config", "cert", "ca", "custom_turn_ips", "client_ids", "dns_servers"]

    /// The activity's `choices` with its `captions`, the base set then the type's own.
    static func choices(_ key: String, type: String, object: [String: Any] = [:]) -> [(String, String)]? {
        func zip2(_ values: [String], _ captions: [String]? = nil) -> [(String, String)] {
            values.enumerated().map { (captions?[safe: $0.offset] ?? $0.element, $0.element) }
        }
        switch (type, key) {
        // One hash carries 27 workers of qWDTT, but Android offers the whole list; a TARVIS server names its own limit.
        case ("qwdtt", "workers"): return zip2(stride(from: 9, through: 162, by: 9).map(String.init))
        case ("csqtt", "workers"): return zip2(["5"] + stride(from: 10, through: 100, by: 10).map(String.init))
        case ("wdttplus", "workers"):
            let own = (object["max_workers"] as? Int ?? 0) / 9 * 9
            return zip2(stride(from: 9, through: own >= 9 ? min(own, 108) : 108, by: 9).map(String.init))
        case ("mrtt", "provider"): return zip2(["vk", "max", "teams"], ["VK", "MAX", "VK Teams (без аккаунта)"])
        case ("mrtt", "turn_transport"): return zip2(["udp", "tcp"], ["UDP", "TCP"])
        case ("csqtt", "obfs"):
            if object["csqtt_version"] as? String == "2.1.9" { return zip2(["audio", "video"], ["Аудио", "Видео"]) }
            return zip2(["unified", "audio", "video"], ["Аудио + видео", "Аудио", "Видео"])
        case ("csqtt", "turn_transport"): return zip2(["udp", "tcp_tls"], ["UDP", "TCP/TLS"])
        case ("csqtt", "hash_source"): return zip2(["manual", "auto", "auto_js"], ["Вручную", "Созданные в клиенте", "Auto JS"])
        case ("csqtt", "fingerprint"): return zip2(["firefox", "chrome", "safari", "edge", "opera"])
        case ("freeturn", "provider"): return zip2(["vk", "direct"], ["Через TURN звонка VK", "Напрямую к серверу"])
        case (_, "turn_tcp"): return zip2(["false", "true"], ["UDP", "TCP"])
        case ("aivpn", "mask"):
            let masks = ["auto", "webrtc_zoom_v3", "quic_https_v2", "webrtc_yandex_telemost_v1", "webrtc_vk_teams_v1", "webrtc_sberjazz_v1",
                         "telegram_calls_v1", "whatsapp_voip_v1", "vk_video_v1", "sber_salute_v1", "avito_api_v1"]
            return zip2(masks, ["Автоматически"] + masks.dropFirst())
        case ("aivpn", "adaptive_level"): return zip2(["0", "1", "2", "3"])
        case ("openfluxkey", "transport"):
            return zip2(["yandex", "volga", "max", "boards", "mailru", "mts", "telemost", "cupsonline", "avito", "yandex_multistream", "dion", "ktalk", "ok"],
                        ["Яндекс Документы", "Яндекс Волга", "MAX", "Яндекс Доски", "Mail.ru", "МТС Линк", "Телемост", "Cups.online", "Авито",
                         "Яндекс Документы, несколько", "DION", "Контур.Толк", "Одноклассники"])
        case ("openfluxkey", "dion_guests"): return zip2(["1", "2", "3", "4"])
        case (_, "srtp_mode"): return zip2(["auto", "wrap", "dtls"], ["Автоматически", "WRAP-SRTP", "DTLS-SRTP"])
        case (_, "hash_source"): return zip2(["manual", "auto"], ["Вручную", "Созданные в клиенте"])
        case (_, "mode"): return zip2(["raw", "wg"], ["RAW", "WG"])
        case (_, "obfs"): return zip2(["audio", "video", "unified"], ["Аудио", "Видео", "Аудио + видео"])
        case (_, "dpi_split"): return zip2(["off", "light", "medium", "heavy"], ["Выключено", "Лёгкое", "Среднее", "Сильное"])
        case (_, "vk_anon_path"): return zip2(["vkcalls", "legacy"], ["Звонок VK", "Капча"])
        case (_, "captcha_mode"): return zip2(["auto", "wv", "rjs"], ["Автоматически, с переходом в браузер", "Окно браузера", "Автоматически"])
        case (_, "provider"):
            return zip2(["jitsi", "telemost", "wbstream", "vkcalls", "vkteams", "mtslink", "dion", "salutejazz", "max", "ktalk", "bitrix24"],
                        ["Jitsi", "Телемост", "WBStream", "VK Calls", "VK Teams", "MTS Link", "DION", "SaluteJazz", "MAX", "Kontur Talk", "Bitrix24"])
        case (_, "transport"): return zip2(["datachannel", "vp8channel", "seichannel", "videochannel"])
        case (_, "video-codec"): return zip2(["qrcode", "tile"])
        case (_, "video-qr-recovery"): return zip2(["low", "medium", "high", "highest"])
        case (_, "type"): return zip2(["socks", "ssh", "shadowsocks"], ["SOCKS5", "SSH", "Shadowsocks"])
        case (_, "record_type"):
            let types = ["txt", "cname", "a", "aaaa", "mx", "ns", "srv", "null", "caa"]
            return zip2(types, types.map { $0.uppercased() })
        case (_, "congestion_control"): return zip2(["bbr", "dcubic"], ["BBR", "DCUBIC"])
        case (_, "encryption"): return zip2(["0", "1", "2", "3", "4", "5"], ["Нет", "XOR", "ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"])
        case (_, "configPreset"):
            return zip2(["default", "speed", "survival", "tcp-survival", "master-storm"], ["Default", "Speed", "Survival", "TCP Survival", "Master/Storm"])
        case (_, "method"): return zip2(["chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm"])
        case (_, "engine"): return zip2(["wdttplus", "qwdtt"], ["TARVIS (WDTT Plus)", "qWDTT"])
        case (_, "csqtt_version"): return zip2(["2.5.0", "2.1.9", "3.0.0", "2.5.3", "2.6.0", ""], ["CSQTT 2.5.0", "CSQTT 2.1.9", "csqttr 3.1", "csqttr 2.5.3", "Sanity", "Спрашивать при подключении (???)"])
        case (_, "tunnel_mode"): return zip2(["udp", "tcp"], ["UDP: встроенный WireGuard", "TCP: первое звено цепочки"])
        case (_, "relay_transport"): return zip2(["tcp", "udp"], ["TCP/TLS", "UDP"])
        case (_, "obf_profile"): return zip2(["none", "rtpopus", "rtpopus2", "rtpopus3"])
        case (_, "dns_mode"): return zip2(["auto", "plain", "doh"], ["Автоматически", "UDP/53", "DNS-over-HTTPS"])
        default: return nil
        }
    }

    /// The values offered beside a field that also takes any other (AnchoredTextPreference).
    static func suggestions(_ key: String) -> [String] {
        switch key {
        case "go_dns": return ["yandex", "cloudflare", "google", "doh-yandex", "doh-cloudflare", "doh-google", "operator"]
        case "dns": return ["8.8.8.8:53", "1.1.1.1:53", "77.88.8.8:53"]
        default: return []
        }
    }

    /// The ranges of the activity's optionLimits: a number outside them is not taken.
    static let limits: [String: ClosedRange<Int>] = [
        "vp8-fps": 1...120, "vp8-batch": 1...64, "fps": 1...120, "batch": 1...64, "frag": 1...65535, "ack-ms": 1...60000, "video-w": 1...4096,
        "video-h": 1...4096, "video-fps": 1...120, "video-qr-size": 0...65535, "video-tile-module": 1...270, "video-tile-rs": 0...200,
        "server_port": 1...65535, "raw_port": 1...65535, "direct_port": 1...65535, "threads": 0...256, "streams_per_cred": 0...256,
    ]

    /// The channel a service needs when the chosen one does not run on it.
    static func olcTransport(_ provider: String, _ current: String) -> String? {
        switch provider {
        case "salutejazz", "max", "ktalk", "bitrix24": return "datachannel"
        case "vkcalls", "vkteams", "mtslink", "dion": return "vp8channel"
        case "telemost": return ["datachannel", "seichannel"].contains(current) ? "vp8channel" : nil
        case "wbstream": return current == "datachannel" ? "vp8channel" : nil
        default: return nil
        }
    }

    private static func olcOption(_ key: String, _ transport: String) -> Bool {
        switch transport {
        case "videochannel": return key.hasPrefix("video-")
        case "vp8channel": return key.hasPrefix("vp8-")
        case "seichannel": return !key.contains("-") || key == "ack-ms"
        default: return false
        }
    }

    /// The fields the activity shows for this transport, in its order, that the profile carries.
    static func fields(type: String, object: [String: Any]) -> [Field] {
        let list = order[type] ?? other
        return list.filter { $0 != "name" && value($0, type: type, object: object) != nil && !(value($0, type: type, object: object) is [String: Any]) }
            .filter { visible($0, type: type, object: object) }
            .map(Field.init)
    }

    /// The activity's refreshEditors rules.
    static func visible(_ path: String, type: String, object: [String: Any]) -> Bool {
        func string(_ p: String) -> String { ProfileFormFields.value(object, p).map { "\($0)" } ?? "" }
        switch (type, path) {
        case ("openfluxkey", "e2e_encryption"): return !["mailru", "boards", "telemost", "cupsonline", "avito", "dion", "ktalk", "ok"].contains(string("transport"))
        case ("openfluxkey", "doc_url"): return !["max", "yandex_multistream"].contains(string("transport"))
        case ("openfluxkey", "doc_urls"): return string("transport") == "yandex_multistream"
        case ("openfluxkey", "dion_guests"): return string("transport") == "dion"
        case ("openfluxkey", "ok_auth_token"): return string("transport") == "ok"
        case ("openfluxkey", "max_uid"), ("openfluxkey", "max_token"): return string("transport") == "max"
        case (_, "raw_port"): return string("mode") != "wg"
        case (_, "dpi_split"): return string("csqtt_version") == "2.6.0" && string("turn_transport") != "udp"
        default: break
        }
        if type == "olcrtc", path.hasPrefix("options.") {
            let key = String(path.dropFirst("options.".count)), transport = string("transport")
            return olcOption(key, transport)
        }
        if path.hasPrefix("backend."), path != "backend.type" {
            let uses: [String]
            switch string("backend.type") {
            case "ssh": uses = ["user", "password", "pk"]
            case "shadowsocks": uses = ["password", "method"]
            default: uses = ["user", "password"]
            }
            return uses.contains(String(path.dropFirst("backend.".count)))
        }
        return true
    }
}

/// JSONSerialization gives booleans and numbers both as NSNumber: CFBoolean tells them apart.
enum JSONKind {
    static func isBool(_ value: Any?) -> Bool {
        guard let value = value as? NSNumber else { return false }
        return CFGetTypeID(value) == CFBooleanGetTypeID()
    }
    static func isNumber(_ value: Any?) -> Bool { value is NSNumber && !isBool(value) }
}

extension Array {
    subscript(safe index: Int) -> Element? { indices.contains(index) ? self[index] : nil }
}

/// The settings of a native transport as Android's preference rows.
struct NativeTransportFields: View {
    @Binding var text: String
    var native = true

    var body: some View {
        if let object = ProfileFormFields.object(text), let type = NativeForms.kind(of: object, native: native) {
            let fields = NativeForms.fields(type: type, object: object)
            if !fields.isEmpty {
                Section("Настройки сервера") {
                    ForEach(fields, id: \.self) { field in row(field, object, type) }
                }.mobileRow()
            }
        }
    }

    @ViewBuilder
    private func row(_ field: NativeForms.Field, _ object: [String: Any], _ type: String) -> some View {
        let current = NativeForms.value(field.path, type: type, object: object)
        let title = type == "aivpn" && field.key == "key" ? "Ключ подключения (aivpn://…)"
            : type == "aivpn" && field.key == "dns" ? "DNS внутри туннеля (до четырёх IPv4 через запятую; пусто — как в оригинале)"
            : type == "l2tp" && field.key == "psk" ? "Общий ключ IPsec (пусто: обычный L2TP без шифрования)"
            : NativeForms.labels[field.key] ?? field.key
        if field.key != "turn_tcp", JSONKind.isBool(current), let flag = current as? Bool {
            Toggle(isOn: Binding(get: { flag }, set: { write(field.path, $0) })) {
                if type == "wdttplus", let summary = NativeForms.wdttPlusSummaries[field.key] {
                    PrefLabel(title: title, summary: summary)
                } else {
                    Text(title)
                }
            }
            .disabled(field.key == "rt_masque_server_bootstrap" && object["rt_masque"] as? Bool != true)
        } else if type == "mrtt", field.key == "workers", let count = current as? Int {
            PrefSliderRow(title: title, range: 1...max(1, min(100, object["max_workers"] as? Int ?? 100)), value: Binding(get: { count }, set: { write(field.path, $0) }))
        } else if type == "qwdtt", field.key == "workers", let count = current as? Int {
            PrefSliderRow(title: title, range: 9...162, step: 9, value: Binding(get: { count }, set: { write(field.path, $0) }))
        } else if type == "wdttplus", field.key == "workers", let count = current as? Int {
            let own = (object["max_workers"] as? Int ?? 0) / 9 * 9
            let upper = own >= 9 ? min(own, 108) : 108
            PrefSliderRow(title: title, range: 9...upper, step: 9, value: Binding(get: { count }, set: { write(field.path, $0) }))
        } else if type == "csqtt", field.key == "workers", let count = current as? Int {
            PrefSliderRow(title: title, range: 5...100, step: 5, value: Binding(get: { count }, set: { write(field.path, $0) }))
        } else if type == "freeturn", field.key == "threads", let count = current as? Int {
            PrefSliderRow(title: title, range: 1...64, value: Binding(get: { count }, set: { write(field.path, $0) }))
        } else if let base = NativeForms.choices(field.key, type: type, object: object) {
            let value = JSONKind.isBool(current) ? (current as? Bool == true ? "true" : "false") : current.map { "\($0)" } ?? ""
            let options = base.contains { $0.1 == value } || value.isEmpty ? base : base + [(value, value)]
            PrefChoiceRow(title: title, options: options, selection: Binding(
                get: { value },
                set: { (new: String) in
                    if JSONKind.isBool(current) { write(field.path, new == "true") }
                    else if JSONKind.isNumber(current), let n = Int(new) { write(field.path, n) } else { write(field.path, new) }
                }))
        } else if let array = current as? [Any] {
            PrefTextRow(title: title, value: Binding(
                get: { array.map { "\($0)" }.joined(separator: "\n") },
                set: { (new: String) in write(field.path, ProtocolForms.list(new, like: array) ?? [Any]()) }), multiline: true)
        } else {
            PrefTextRow(title: title, value: Binding(
                get: { current.map { "\($0)" } ?? "" },
                set: { (new: String) in
                    let t = new.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let range = NativeForms.limits[field.key], !(Int(t).map(range.contains) ?? false) { return }
                    if JSONKind.isNumber(current) { if let n = Int(t) { write(field.path, n) } } else { write(field.path, new) }
                }),
                secret: NativeForms.secrets.contains(field.key), numeric: JSONKind.isNumber(current),
                multiline: NativeForms.multiline.contains(field.key),
                suggestions: type == "aivpn" ? [] : NativeForms.suggestions(field.path))
        }
    }

    private func write(_ path: String, _ value: Any) {
        guard var object = ProfileFormFields.object(text) else { return }
        ProfileFormFields.set(&object, path.split(separator: ".").map(String.init), value)
        if object["type"] as? String == "csqtt", path == "csqtt_version", value as? String == "2.1.9",
           object["obfs"] as? String == "unified" {
            object["obfs"] = "audio"
        }
        if object["type"] as? String == "olcrtc", path == "provider", let provider = value as? String,
           let transport = NativeForms.olcTransport(provider, object["transport"] as? String ?? "") {
            object["transport"] = transport
        }
        if let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
           let json = String(data: data, encoding: .utf8) {
            text = json
        }
    }
}

// MARK: Android preference rows

/// EditTextPreference: the title with the value as its summary; a tap opens the edit dialog.
struct PrefTextRow: View {
    @Environment(\.palette) private var palette
    let title: String
    @Binding var value: String
    var secret = false
    var numeric = false
    var multiline = false
    var placeholder: String?
    /// Ready values: a tap offers them, with typing one's own last.
    var suggestions: [String] = []
    @State private var editing = false
    @State private var draft = ""

    var body: some View {
        Group {
            if suggestions.isEmpty {
                Button(action: edit) { PrefLabel(title: title, summary: summary) }
            } else {
                Menu {
                    let list = value.isEmpty || suggestions.contains(value) ? suggestions : suggestions + [value]
                    ForEach(list, id: \.self) { item in
                        Button {
                            value = item
                        } label: {
                            if item == value {
                                Label { Text(verbatim: item) } icon: { Image(systemName: "checkmark") }
                            } else {
                                Text(verbatim: item)
                            }
                        }
                    }
                    Divider()
                    Button("Ввести вручную", action: edit)
                } label: {
                    PrefLabel(title: title, summary: summary)
                }
            }
        }
        .buttonStyle(.plain)
        .alert(title, isPresented: Binding(get: { editing && !multiline }, set: { editing = $0 })) {
            if secret {
                SecureField(placeholder ?? title, text: $draft)
            } else {
                TextField(placeholder ?? title, text: $draft)
                    .keyboardType(numeric ? .numbersAndPunctuation : .default)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            Button("Отмена", role: .cancel) {}
            Button("OK") { value = draft }
        }
        .sheet(isPresented: Binding(get: { editing && multiline }, set: { editing = $0 })) {
            NavigationStack {
                TextEditor(text: $draft)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .padding(12)
                    .navigationTitle(title)
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Отмена") { editing = false } }
                        ToolbarItem(placement: .confirmationAction) { Button("OK") { value = draft; editing = false } }
                    }
            }
            .presentationDetents([.medium, .large])
            .mobileThemed()
        }
    }

    private func edit() {
        draft = value
        editing = true
    }

    private var summary: String {
        if value.isEmpty { return placeholder ?? "Не задано" }
        if secret { return String(repeating: "•", count: min(value.count, 12)) }
        return multiline ? value.replacingOccurrences(of: "\n", with: ", ") : value
    }
}

/// SimpleMenuPreference: the title with the chosen caption; a tap opens the choice.
struct PrefChoiceRow: View {
    let title: String
    let options: [(String, String)]
    @Binding var selection: String

    var body: some View {
        Menu {
            ForEach(options, id: \.1) { option in
                Button {
                    selection = option.1
                } label: {
                    if option.1 == selection {
                        Label { Text(verbatim: option.0) } icon: { Image(systemName: "checkmark") }
                    } else {
                        Text(verbatim: option.0)
                    }
                }
            }
        } label: {
            PrefLabel(title: title, summary: options.first { $0.1 == selection }?.0 ?? (selection.isEmpty ? "Не задано" : selection))
        }
        .buttonStyle(.plain)
    }
}

/// SeekBarPreference: the title with the value beside its slider. The profile takes the value when the finger lifts.
struct PrefSliderRow: View {
    @Environment(\.palette) private var palette
    let title: String
    let range: ClosedRange<Int>
    var step: Int = 1
    @Binding var value: Int
    @State private var dragged: Double?

    var body: some View {
        let shown = dragged ?? Double(min(max(value, range.lowerBound), range.upperBound))
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title).font(.geologica(16)).foregroundStyle(palette.text)
                Spacer()
                Text(String(Int(shown))).font(.geologica(14)).foregroundStyle(palette.muted).monospacedDigit()
            }
            Slider(value: Binding(get: { shown }, set: { dragged = $0 }),
                   in: Double(range.lowerBound)...Double(range.upperBound), step: Double(max(1, step))) { editing in
                guard !editing, let picked = dragged else { return }
                value = Int(picked)
                dragged = nil
            }
            .accessibilityLabel(Text(title))
        }
        .padding(.vertical, 2)
    }
}

struct PrefLabel: View {
    @Environment(\.palette) private var palette
    let title: String
    let summary: String
    var lines: Int? = 3

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.geologica(16)).foregroundStyle(palette.text)
            Text(summary).font(.geologica(14)).foregroundStyle(palette.muted).lineLimit(lines)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .padding(.vertical, 2)
    }
}
