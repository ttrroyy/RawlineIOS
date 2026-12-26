import Foundation
import Security
import SwiftUI

/// WebDAV backups in the folder Rawline desktop and RawlineMobile share (default "Rawline"): their
/// `.thrbackup` files restore the servers and subscriptions here, and this app uploads its own JSON copy
/// next to them (the others list only `.thrbackup`, so it does not disturb them).
struct WebDAVConfig: Codable, Equatable {
    var server = ""
    var user = ""
    var path = "Rawline"

    static func load() -> WebDAVConfig {
        guard let data = UserDefaults.standard.data(forKey: "webdav"),
              let config = try? JSONDecoder().decode(WebDAVConfig.self, from: data) else { return WebDAVConfig() }
        return config
    }

    func save() {
        UserDefaults.standard.set(try? JSONEncoder().encode(self), forKey: "webdav")
    }

    /// The password stays in the Keychain.
    static var password: String { readPassword() ?? "" }

    /// "" when none is saved, nil when the Keychain would not give it.
    static func readPassword() -> String? {
        let (data, status) = KeychainItem.read("webdav")
        if status == errSecItemNotFound { return "" }
        guard status == errSecSuccess, let data else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Updated in place: a refused write leaves the old password, not none.
    static func savePassword(_ password: String) -> OSStatus {
        KeychainItem.store(password.isEmpty ? nil : Data(password.utf8), account: "webdav")
    }

    var folder: URL? {
        guard var url = URL(string: server.trimmingCharacters(in: .whitespaces)),
              ["http", "https"].contains(url.scheme?.lowercased() ?? "") else { return nil }
        for segment in path.split(separator: "/") where !segment.isEmpty {
            url.appendPathComponent(String(segment))
        }
        return url
    }
}

struct WebDAVEntry: Identifiable, Hashable {
    let name: String
    let url: URL
    var id: String { url.absoluteString }
}

enum WebDAVClient {
    static func request(_ url: URL, method: String, config: WebDAVConfig, body: Data? = nil, depth: String? = nil) -> URLRequest {
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.httpMethod = method
        let password = WebDAVConfig.password
        // A server that is open to everyone may refuse an empty login.
        if !config.user.isEmpty || !password.isEmpty {
            request.setValue("Basic " + Data("\(config.user):\(password)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        }
        if let depth { request.setValue(depth, forHTTPHeaderField: "Depth") }
        if let body {
            request.httpBody = body
            request.setValue(method == "PROPFIND" ? "application/xml; charset=utf-8" : "application/octet-stream",
                             forHTTPHeaderField: "Content-Type")
        }
        return request
    }

    static func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await URLSession.shared.data(for: request, delegate: SameServer())
    }

    /// The login and the backup go only to the server the user named: a redirect to another one, or from https to
    /// http, is not followed and its answer is shown as the error.
    private final class SameServer: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            let from = task.originalRequest?.url, to = request.url
            completionHandler(WebDAVClient.sameServer(from, to) ? request : nil)
        }
    }

    /// One scheme, host and port; ":443" of https and ":80" of http are the same as none.
    static func sameServer(_ a: URL?, _ b: URL?) -> Bool {
        func port(_ url: URL?) -> Int? { url?.port ?? ["https": 443, "http": 80][url?.scheme?.lowercased() ?? ""] }
        return a?.host?.lowercased() == b?.host?.lowercased() && a?.scheme?.lowercased() == b?.scheme?.lowercased() && port(a) == port(b)
    }

    static func check(_ response: URLResponse, allow: Set<Int> = []) throws {
        guard let http = response as? HTTPURLResponse else { throw VKError("WebDAV: нет ответа") }
        if (300..<400).contains(http.statusCode) {
            throw VKError(String(localized: "WebDAV: сервер отправляет на другой адрес. Укажите в настройках его окончательный адрес."))
        }
        guard (200..<300).contains(http.statusCode) || allow.contains(http.statusCode) else {
            throw VKError("WebDAV: HTTP \(http.statusCode)")
        }
    }

    /// MKCOL each folder segment in turn; 405 means it is already there.
    static func ensureFolder(_ config: WebDAVConfig) async throws {
        guard var url = URL(string: config.server.trimmingCharacters(in: .whitespaces)) else { throw VKError("WebDAV: неверный адрес") }
        for segment in config.path.split(separator: "/") where !segment.isEmpty {
            url.appendPathComponent(String(segment))
            let (_, response) = try await send(request(url, method: "MKCOL", config: config))
            try check(response, allow: [405])
        }
    }

    static func upload(_ file: URL, config: WebDAVConfig) async throws {
        guard let folder = config.folder else { throw VKError("WebDAV: неверный адрес") }
        try await ensureFolder(config)
        let data = try Data(contentsOf: file)
        let (_, response) = try await send(request(folder.appendingPathComponent(file.lastPathComponent),
                                                                           method: "PUT", config: config, body: data))
        try check(response)
    }

    static func list(config: WebDAVConfig) async throws -> [WebDAVEntry] {
        guard let folder = config.folder else { throw VKError("WebDAV: неверный адрес") }
        let body = Data(#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getlastmodified/></d:prop></d:propfind>"#.utf8)
        let (data, response) = try await send(request(folder.appendingPathComponent("/"), method: "PROPFIND",
                                                                               config: config, body: body, depth: "1"))
        try check(response)
        return ListingParser.parse(data).compactMap { href -> WebDAVEntry? in
            // Only files of the same server: the login goes with every download (Basic auth), so a listing
            // must not point it at another host.
            guard let url = URL(string: href, relativeTo: folder)?.absoluteURL, sameServer(url, folder) else { return nil }
            let name = url.lastPathComponent.removingPercentEncoding ?? url.lastPathComponent
            let lower = name.lowercased()
            guard lower.hasSuffix(".thrbackup") || lower.hasSuffix(".rwlbackup") || (lower.hasPrefix("rawline-ios") && lower.hasSuffix(".json")),
                  !name.contains("/") else { return nil }
            return WebDAVEntry(name: name, url: url)
        }.sorted { $0.name > $1.name }
    }

    static func download(_ entry: WebDAVEntry, config: WebDAVConfig) async throws -> URL {
        let (temp, response) = try await URLSession.shared.download(for: request(entry.url, method: "GET", config: config), delegate: SameServer())
        try check(response)
        // A copy of thousands of servers takes a few megabytes.
        if let size = try temp.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > 256 << 20 {
            try? FileManager.default.removeItem(at: temp)
            throw VKError(String(localized: "Файл слишком большой"))
        }
        let target = FileManager.default.temporaryDirectory.appendingPathComponent("rawline-" + UUID().uuidString + "-" + entry.name)
        try FileManager.default.moveItem(at: temp, to: target)
        return target
    }
}

/// The addresses of the files in a PROPFIND multistatus: folders are left out, whatever they are called.
private final class ListingParser: NSObject, XMLParserDelegate {
    private var hrefs: [String] = []
    private var text = ""
    private var inHref = false
    /// Of the d:response being read: its own address (an error or a property may name others) and whether it is a folder.
    private var href: String?
    private var folder = false

    static func parse(_ data: Data) -> [String] {
        let delegate = ListingParser()
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = true
        parser.delegate = delegate
        parser.parse()
        return delegate.hrefs
    }

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
                attributes: [String: String] = [:]) {
        guard namespaceURI == "DAV:" else { return }
        switch name {
        case "response": (href, folder) = (nil, false)
        case "href" where href == nil: (inHref, text) = (true, "")
        case "collection": folder = true
        default: break
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        if inHref { text += string }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        guard namespaceURI == "DAV:" else { return }
        if name == "href", inHref {
            inHref = false
            href = text.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if name == "response", let href, !folder {
            hrefs.append(href)
        }
    }
}

/// Settings → WebDAV.
struct WebDAVView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var config = WebDAVConfig.load()
    @State private var password = WebDAVConfig.password
    /// What the field started with or was saved as: only a change is written, so a password the Keychain would
    /// not give is not removed by leaving the screen.
    @State private var savedPassword = WebDAVConfig.password
    @State private var entries: [WebDAVEntry] = []
    @State private var busy = false
    @State private var status: String?

    var body: some View {
        Form {
            Section {
                TextField("https://dav.example.com/remote.php/dav/files/me", text: $config.server)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                TextField("Пользователь", text: $config.user)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField("Пароль", text: $password)
                TextField("Папка", text: $config.path)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: {
                Text("Сервер")
            } footer: {
                Text("Та же папка, что у Rawline на компьютере и Android: их копии (.thrbackup) восстанавливают серверы и подписки здесь.")
            }
            Section {
                Button("Загрузить копию этого устройства") { run { try await upload() } }
                Button("Обновить список") { run { try await refresh() } }
            }
            if !entries.isEmpty {
                Section("Копии на сервере") {
                    ForEach(entries) { entry in
                        Button(entry.name) { run { try await restore(entry) } }
                    }
                }
            }
            if let status {
                Section { Text(status).font(.footnote) }
            }
        }
        .mobileForm()
        .disabled(busy)
        .navigationTitle("WebDAV")
        .onDisappear(perform: persist)
    }

    private func persist() {
        config.save()
        guard password != savedPassword else { return }
        let result = WebDAVConfig.savePassword(password)
        if result == errSecSuccess { savedPassword = password } else { status = KeychainItem.failure(result) }
    }

    private func run(_ work: @escaping () async throws -> Void) {
        guard !busy else { return }
        persist()
        busy = true
        Task {
            do { try await work() } catch { status = error.localizedDescription }
            busy = false
        }
    }

    private func upload() async throws {
        guard let file = store.exportBackup() else { return }
        defer { try? FileManager.default.removeItem(at: file) }
        try await WebDAVClient.upload(file, config: config)
        status = "Загружено: \(file.lastPathComponent)"
        try await refresh()
    }

    private func refresh() async throws {
        entries = try await WebDAVClient.list(config: config)
        if entries.isEmpty { status = "В папке нет копий" }
    }

    private func restore(_ entry: WebDAVEntry) async throws {
        let file = try await WebDAVClient.download(entry, config: config)
        defer { try? FileManager.default.removeItem(at: file) }
        if !store.restoreIfBackup(file) {
            status = "Это не резервная копия"
        } else {
            status = store.message
        }
    }
}
