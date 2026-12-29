import Foundation
import SwiftUI
import WebKit

/// The web session a sign-in leaves (RawlineMobile's VkRelayAccount, VkRelayOAuth and VkRelayRequests): its cookies
/// give a new calls token before each launch, without a window.
enum VKWebSession {
    struct Cookie: Codable, Equatable {
        var name: String
        var value: String
        var domain: String
        var path: String
        var expires: Date?
        var secure: Bool

        init(_ cookie: HTTPCookie) {
            (name, value, domain, path) = (cookie.name, cookie.value, cookie.domain, cookie.path)
            (expires, secure) = (cookie.expiresDate, cookie.isSecure)
        }

        init(name: String, value: String, domain: String, path: String = "/", expires: Date? = nil, secure: Bool = true) {
            (self.name, self.value, self.domain, self.path, self.expires, self.secure) = (name, value, domain, path, expires, secure)
        }

        var http: HTTPCookie? {
            var properties: [HTTPCookiePropertyKey: Any] = [.name: name, .value: value, .domain: domain, .path: path]
            if let expires { properties[.expires] = expires }
            if secure { properties[.secure] = "TRUE" }
            return HTTPCookie(properties: properties)
        }
    }

    struct Account {
        var token: String
        var user: String
        var name: String
        var cookies: [Cookie]
        var agent: String
        var lasting: String?
    }

    /// What asking for a token gave: the token, one without an end date if there was, and the session as the service left it.
    struct Renewal {
        var token: String?
        var lasting: String?
        var cookies: [Cookie]
    }

    /// As proxy-turn-vk-android: a calls token is kept 30 minutes.
    static let tokenLifetime: TimeInterval = 30 * 60

    /// Only the service's own pages (VkRelayOAuth.trustedHttps).
    static func trusted(_ url: URL?) -> Bool {
        guard let url, url.scheme?.lowercased() == "https", url.user == nil, url.port == nil || url.port == 443,
              let host = url.host?.lowercased() else { return false }
        return ["vk.com", "vk.ru"].contains { host == $0 || host.hasSuffix("." + $0) }
    }

    static func own(_ cookies: [HTTPCookie]) -> [Cookie] {
        cookies.filter { cookie in
            let domain = cookie.domain.lowercased()
            return ["vk.com", "vk.ru"].contains { domain == $0 || domain.hasSuffix("." + $0) }
        }.map(Cookie.init)
    }

    private static func bare(_ domain: String) -> String {
        domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    static func signedIn(_ cookies: [Cookie]) -> Bool { cookies.contains { $0.name == "remixsid" && $0.value.count >= 8 } }

    /// A fresh sign-in: its token and whose it is; nil when the service does not confirm it.
    static func verify(_ cookies: [Cookie], agent: String) async -> Account? {
        var renewed = await renew(cookies, agent: agent)
        guard let token = renewed.token, let owner = await Self.owner(token) else { return nil }
        if renewed.lasting == nil {
            // While the sign-in is fresh, the service may also give a token without an end date; no matter if not.
            let spare = await renew(renewed.cookies, agent: agent, web: false, until: Date().addingTimeInterval(15))
            (renewed.lasting, renewed.cookies) = (spare.lasting, spare.cookies)
        }
        return Account(token: token, user: owner.id, name: owner.name, cookies: renewed.cookies, agent: agent, lasting: renewed.lasting)
    }

    /// A new calls token from the saved session: login.vk.*'s web_token, then the OAuth pages over HTTP.
    static func renew(_ cookies: [Cookie], agent: String, web: Bool = true, until: Date = .distantFuture) async -> Renewal {
        let config = configuration(cookies, agent: agent)
        let session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var token: String?, lasting: String?
        if web { for domain in ["vk.ru", "vk.com"] where token == nil { token = await webToken(session, domain) } }
        for host in oauthHosts where token == nil {
            guard let given = await oauthToken(session, host, until: until) else { continue }
            token = given.token
            if given.endless { lasting = given.token }
        }
        // The service may have renewed the session in its answers, also when it gave no token. A refusal never
        // drops the session itself.
        var latest = own(config.httpCookieStorage?.cookies ?? [])
        // By domain: "DELETED", an empty value or an expired one is such a refusal.
        latest.removeAll { $0.name == "remixsid" && !signedIn([$0]) }
        latest += cookies.filter { saved in
            signedIn([saved]) && !latest.contains { $0.name == saved.name && bare($0.domain) == bare(saved.domain) }
        }
        return Renewal(token: token, lasting: lasting, cookies: latest)
    }

    private static func configuration(_ cookies: [Cookie], agent: String) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 20
        config.httpCookieAcceptPolicy = .always
        config.httpAdditionalHeaders = ["User-Agent": agent]
        for cookie in cookies { if let http = cookie.http { config.httpCookieStorage?.setCookie(http) } }
        return config
    }

    private static func validToken(_ token: String) -> Bool {
        !token.isEmpty && token.count <= 4096 && !token.contains(where: \.isWhitespace)
    }

    private static func webToken(_ session: URLSession, _ domain: String) async -> String? {
        var request = URLRequest(url: URL(string: "https://login.\(domain)/?act=web_token")!)
        request.httpMethod = "POST"
        request.setValue("https://\(domain)", forHTTPHeaderField: "Origin")
        request.setValue("https://\(domain)/", forHTTPHeaderField: "Referer")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data("version=1&app_id=6287487&access_token=".utf8)
        guard let (data, _) = try? await session.data(for: request),
              let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let token = (body["data"] as? [String: Any])?["access_token"] as? String, validToken(token) else { return nil }
        return token
    }

    static let oauthHosts = ["oauth.vk.ru", "oauth.vk.com"]

    private static func oauthToken(_ session: URLSession, _ host: String, until: Date) async -> (token: String, endless: Bool)? {
        let state = UUID().uuidString
        var next = URL(string: "https://\(host)/authorize?client_id=6287487&display=mobile&redirect_uri=https%3A%2F%2F\(host)%2Fblank.html&response_type=token&scope=messages&state=\(state)&v=5.199")
        for _ in 0..<12 {
            guard Date() < until, let url = next, trusted(url), let (data, response) = try? await session.data(from: url),
                  let http = response as? HTTPURLResponse else { return nil }
            if let location = http.value(forHTTPHeaderField: "Location") {
                next = URL(string: location, relativeTo: url)?.absoluteURL
            } else if http.statusCode == 200 {
                next = nextPage(String(decoding: data, as: UTF8.self))
            } else {
                return nil
            }
            if let next, let token = tokenField(next, state: state) { return token }
        }
        return nil
    }

    /// VkRelayOAuth.tokenFields: access_token of oauth.vk.*/blank.html with our state, and whether it has no end date
    /// (or lives longer than a day).
    static func tokenField(_ url: URL, state: String) -> (token: String, endless: Bool)? {
        guard trusted(url), oauthHosts.contains(url.host ?? ""), url.path == "/blank.html" else { return nil }
        var fields: [String: String] = [:]
        for part in [url.query, url.fragment].compactMap({ $0 }).flatMap({ $0.split(separator: "&") }) {
            let pair = part.split(separator: "=", maxSplits: 1).map { String($0).removingPercentEncoding ?? String($0) }
            guard pair.count == 2, fields[pair[0]] == nil else { return nil }
            fields[pair[0]] = pair[1]
        }
        guard fields["state"] == state, let token = fields["access_token"], validToken(token) else { return nil }
        return (token, fields["expires_in"].flatMap(Double.init).map { $0 <= 0 || $0 > 25 * 3600 } ?? false)
    }

    /// The next address of a grant page (VkRelayOAuth.nextAuthorizeUrl).
    static func nextPage(_ body: String) -> URL? {
        for pattern in [#"location\.href\s*=\s*["']([^"']+)["']"#, #"https://login\.vk\.(?:com|ru)/\?act=grant_access[^"'\s<]+"#] {
            if let range = body.range(of: pattern, options: .regularExpression),
               let inner = body[range].range(of: #"https://[^"'\s<]+"#, options: .regularExpression) {
                return URL(string: body[inner].replacingOccurrences(of: "&amp;", with: "&"))
            }
        }
        return nil
    }

    /// Whether the service still takes a token: nil when it did not say.
    static func accepted(_ token: String) async -> Bool? {
        guard let reply = await usersGet(token) else { return nil }
        if reply["response"] != nil { return true }
        let code = (reply["error"] as? [String: Any])?["error_code"] as? Int
        return code.map { [5, 27, 28].contains($0) } == true ? false : nil
    }

    private static func owner(_ token: String) async -> (id: String, name: String)? {
        guard let person = (await usersGet(token)?["response"] as? [[String: Any]])?.first,
              let id = person["id"] as? Int, id > 0 else { return nil }
        let name = [person["first_name"], person["last_name"]].compactMap { $0 as? String }.filter { !$0.isEmpty }.joined(separator: " ")
        return (String(id), name)
    }

    private static func usersGet(_ token: String) async -> [String: Any]? {
        var request = URLRequest(url: URL(string: "https://api.vk.ru/method/users.get")!, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let safe = token.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? token
        request.httpBody = Data("access_token=\(safe)&v=5.199".utf8)
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        guard let (data, _) = try? await session.data(for: request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// The OAuth chain is walked by hand: the token is in a redirect's address.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    }
}

/// The sign-in page of the first service (RawlineMobile's VkRelayActivity): three routes in turn, only the service's own
/// pages, a store of its own that goes with the window.
struct VKWebView: UIViewRepresentable {
    @Binding var status: String?
    let signedIn: @MainActor ([VKWebSession.Cookie], String) async -> Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.addUserScript(WKUserScript(source: Coordinator.hideHeader, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        let web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = context.coordinator
        web.uiDelegate = context.coordinator
        context.coordinator.start(web)
        return web
    }

    func updateUIView(_ web: WKWebView, context: Context) {}

    static func dismantleUIView(_ web: WKWebView, coordinator: Coordinator) { coordinator.stop() }

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        private let parent: VKWebView
        private var timer: Timer?
        private var route = 0
        private var switching = false
        private var checking = false
        private var done = false
        private var typed = ""

        init(_ parent: VKWebView) { self.parent = parent }

        /// VkRelayLogin.startUrl and userAgent: the last route is the desktop site.
        private static let routes = ["https://m.vk.ru/login", "https://m.vk.ru/", "https://vk.ru/login"]
        private static let desktop = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

        /// The old mobile site's empty header above its sign-in form.
        static let hideHeader = "(function(){if(document.getElementById('rawline-mhead'))return;var s=document.createElement('style');s.id='rawline-mhead';s.textContent='#mhead,.mhead{display:none!important}';(document.head||document.documentElement).appendChild(s)})();"

        func start(_ web: WKWebView) {
            open(web)
            timer = Timer.scheduledTimer(withTimeInterval: 0.8, repeats: true) { [weak self, weak web] _ in
                Task { @MainActor in if let web { self?.watch(web) } }
            }
        }

        func stop() {
            done = true
            timer?.invalidate()
            timer = nil
        }

        private func open(_ web: WKWebView) {
            web.customUserAgent = route < 2 ? nil : Self.desktop
            var request = URLRequest(url: URL(string: Self.routes[route])!)
            request.setValue("ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7", forHTTPHeaderField: "Accept-Language")
            web.load(request)
        }

        /// The service's page sometimes ends with "Unknown method": the next route, from a clean session.
        private func nextRoute(_ web: WKWebView) {
            guard !switching, !checking, !done else { return }
            guard route + 1 < Self.routes.count else {
                parent.status = String(localized: "Страница входа не открылась. Попробуйте позже.")
                return
            }
            switching = true
            route += 1
            let store = web.configuration.websiteDataStore
            store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast) { [weak self, weak web] in
                Task { @MainActor in if let web { self?.open(web) } }
            }
        }

        /// Every 0.8 seconds: the "Unknown method" page, and the number typed on the mobile site, which the next page
        /// opens without (VkRelayLogin.errorWatcher and carryLogin).
        private func watch(_ web: WKWebView) {
            guard !done, !checking, VKWebSession.trusted(web.url) else { return }
            let number = typed.filter { $0.isNumber || $0 == "+" || $0 == " " }
            web.evaluateJavaScript(Self.look + "('\(number)')") { [weak self, weak web] result, _ in
                let page = result as? [String: Any]
                Task { @MainActor in
                    guard let self, let web, !self.done else { return }
                    if page?["failed"] as? Bool == true { return self.nextRoute(web) }
                    if let login = page?["login"] as? String, !login.isEmpty { self.typed = login }
                    self.check(web, sure: true)
                }
            }
        }

        private static let look = #"""
        (function(typed){
            var text=((document.body&&document.body.innerText)||'').toLowerCase(), out={failed:text.indexOf('unknown method')!==-1,login:''};
            var f=document.querySelector('input[name="login"]'); if(!f) return out;
            var d=f.value.replace(/\D/g,'');
            if(!/^id\.vk\.(ru|com)$/.test(location.hostname)){ if(d.length>=10) out.login=f.value; return out; }
            var want=typed.replace(/\D/g,'');
            if(window.__rawlineLogin||want.length<10||d.length>3||want.indexOf(d)!==0||/[^+\d\s]/.test(f.value)) return out;
            window.__rawlineLogin=true;
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(f,typed);
            f.dispatchEvent(new Event('input',{bubbles:true}));
            return out;
        })
        """#

        /// Still on the sign-in form (VkRelayLogin.awaitingLogin).
        private static func awaiting(_ url: URL?) -> Bool {
            guard let url, ["id.vk.com", "id.vk.ru"].contains(url.host?.lowercased() ?? "") else { return false }
            let address = url.absoluteString.lowercased()
            return ["authorize", "login", "auth"].contains { address.contains($0) }
        }

        /// Hands the session over once the service has one. sure: between page loads, only a session whose login cookie is there too.
        private func check(_ web: WKWebView, sure: Bool) {
            guard !done, !checking, !switching, VKWebSession.trusted(web.url), !Self.awaiting(web.url) else { return }
            web.configuration.websiteDataStore.httpCookieStore.getAllCookies { [weak self, weak web] all in
                Task { @MainActor in
                    guard let self, let web, !self.done, !self.checking else { return }
                    let cookies = VKWebSession.own(all)
                    // A session the service has just refused is not asked about again until it changes.
                    guard VKWebSession.signedIn(cookies), !sure || cookies.contains(where: { $0.name == "p" }), cookies != self.refused else { return }
                    self.checking = true
                    let agent = (try? await web.evaluateJavaScript("navigator.userAgent")) as? String ?? Self.desktop
                    if await self.parent.signedIn(cookies, agent) { self.stop() } else { self.refused = cookies }
                    self.checking = false
                }
            }
        }

        private var refused: [VKWebSession.Cookie] = []

        func webView(_ web: WKWebView, didFinish navigation: WKNavigation!) {
            switching = false
            check(web, sure: false)
        }

        func webView(_ web: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            switching = false
            let code = (error as NSError).code
            // A page left for another, or one this window does not open.
            if code == NSURLErrorCancelled || code == 102 { return }
            parent.status = String(localized: "Страница не загрузилась. Проверьте интернет и начните вход заново.")
        }

        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            let blankFrame = action.targetFrame?.isMainFrame == false && action.request.url?.scheme == "about"
            return blankFrame || VKWebSession.trusted(action.request.url) ? .allow : .cancel
        }

        /// A window the page opens is shown in this one.
        func webView(_ web: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction,
                     windowFeatures: WKWindowFeatures) -> WKWebView? {
            if VKWebSession.trusted(action.request.url) { web.load(action.request) }
            return nil
        }

        func webView(_ web: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo) async {
            if message.lowercased().contains("unknown method") { nextRoute(web) }
        }
    }
}
