import SwiftUI
import WebKit

struct CaptchaRequest: Identifiable {
    let url: URL
    /// OpenFlux's provider check: the page's cookies go back instead of VK's success_token.
    var cookies = false
    var id: String { url.absoluteString }
}

/// The VK captcha a native transport (qWDTT) asks for: first an automatic press of the checkbox, then the user,
/// in a web view as on Android (MobileCaptchaController): a page script keeps captchaNotRobot.check's success_token, which goes back
/// to the transport as CAPTCHA_RESULT|<token>.
struct CaptchaView: View {
    let request: CaptchaRequest
    let finish: (String) -> Void
    @State private var store = WKWebsiteDataStore.nonPersistent()
    @State private var notYet = false

    var body: some View {
        NavigationStack {
            CaptchaWebView(url: request.url, store: store, watchToken: !request.cookies, finish: finish)
                .ignoresSafeArea(edges: .bottom)
                .navigationTitle(request.cookies ? "Проверка Яндекса" : "Капча VK")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(request.cookies ? "Позже" : "Отмена") { finish("error:closed") }
                    }
                    if request.cookies {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Готово") { submitCookies() }
                        }
                    }
                }
                .alert("Проверка ещё не пройдена", isPresented: $notYet) { Button("OK", role: .cancel) {} }
        }
        .interactiveDismissDisabled()
    }

    /// The page's cookies as one Cookie header, as MobileCaptchaController.cookies() sends them.
    private func submitCookies() {
        store.httpCookieStore.getAllCookies { cookies in
            let header = cookies.filter { Self.providerHost($0.domain) }
                .map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
            if header.isEmpty || header.count > 16384 || header.contains("\n") || header.contains("\r") {
                notYet = true
            } else {
                finish(header)
            }
        }
    }

    private static func providerHost(_ domain: String) -> Bool {
        let host = domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        return ["yandex.ru", "yandex.com", "yandex.net", "ya.ru"].contains { host == $0 || host.hasSuffix("." + $0) }
    }
}

private struct CaptchaWebView: UIViewRepresentable {
    let url: URL
    let store: WKWebsiteDataStore
    let watchToken: Bool
    let finish: (String) -> Void

    // RawlineMobile's MobileCaptchaController.INTERCEPT (the captcha API's success field), plus, as in
    // vk-turn-proxy-ios, what VK's own page sends about this browser: the device descriptor
    // (captchaNotRobot.componentDone) and browser_fp (captchaNotRobot.check), kept for the automatic solver.
    private static let intercept = """
    (() => {
      if (window.__rawlineCaptchaHook) return; window.__rawlineCaptchaHook = true;
      const receive = (text) => { try { const r = JSON.parse(text); const t = r.response?.success_token;
        if (typeof t === 'string') { window.__rawlineCaptchaToken = t;
          // From any frame (VK may put the captcha in a cross-origin iframe the main frame cannot read).
          try { window.webkit.messageHandlers.rawlineCaptcha.postMessage({ token: t, profile: window.__rawlineCaptchaProfile || null }); } catch (e) {} } } catch (e) {} };
      const profile = window.__rawlineCaptchaProfile = { ua: navigator.userAgent || '' };
      const keep = (url, body) => { try {
        if (!String(url).includes('captchaNotRobot.')) return;
        const form = body instanceof URLSearchParams || body instanceof FormData ? body : new URLSearchParams(String(body || ''));
        for (const key of ['device', 'browser_fp']) { const v = form.get(key); if (typeof v === 'string' && v) profile[key] = v; }
      } catch (e) {} };
      const fetchOriginal = window.fetch;
      window.fetch = async function (...args) {
        const target = args[0] && args[0].url ? args[0].url : args[0]; keep(target, args[1] && args[1].body);
        const response = await fetchOriginal.apply(this, args);
        if (response.url.includes('captchaNotRobot.check')) response.clone().text().then(receive); return response; };
      const openOriginal = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function (...args) { this.__rawlineURL = args[1]; return openOriginal.apply(this, args); };
      const sendOriginal = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.send = function (...args) { keep(this.__rawlineURL, args[0]); this.addEventListener('load', () => {
        if (this.responseURL.includes('captchaNotRobot.check') && (!this.responseType || this.responseType === 'text'))
          receive(this.responseText); }); return sendOriginal.apply(this, args); };
    })();
    """

    /// CaptchaAutoScripts.checkbox: "manual" for a slider or kaleidoscope, else the checkbox label as
    /// [left, top, width, height] in CSS pixels; null while the page is not there yet.
    static let checkbox = """
    (() => {
      if (document.querySelector('[class*="SliderCaptcha"], [class*="Kaleidoscope"]')) return 'manual';
      const el = document.querySelector('label.vkc__Checkbox-module__Checkbox') || document.querySelector('label[for="not-robot-captcha-checkbox"]') || document.getElementById('not-robot-captcha-checkbox');
      if (!el) return null;
      const r = el.getBoundingClientRect(), s = getComputedStyle(el);
      if (r.width < 5 || r.height < 5 || s.display === 'none' || s.visibility === 'hidden') return null;
      return [r.left, r.top, r.width, r.height];
    })();
    """

    /// A press on a random point of the label, as the original's touch: pointer and mouse events, then click.
    static func press(x: Double, y: Double, holdMs: Int) -> String {
        """
        (() => {
          const x = \(x), y = \(y);
          const el = document.elementFromPoint(x, y); if (!el) return false;
          const o = { bubbles: true, cancelable: true, view: window, clientX: x, clientY: y, button: 0, pointerType: 'touch', isPrimary: true };
          el.dispatchEvent(new PointerEvent('pointerdown', o)); el.dispatchEvent(new MouseEvent('mousedown', o));
          setTimeout(() => { el.dispatchEvent(new PointerEvent('pointerup', o)); el.dispatchEvent(new MouseEvent('mouseup', o));
            el.dispatchEvent(new MouseEvent('click', o)); }, \(holdMs));
          return true;
        })();
        """
    }

    func makeCoordinator() -> Coordinator { Coordinator(finish: finish) }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        // A fresh, non-persistent store: provider cookies stay out of the app's other web content.
        config.websiteDataStore = store
        config.userContentController.addUserScript(
            WKUserScript(source: Self.intercept, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        if watchToken {
            config.userContentController.add(WeakMessageHandler(context.coordinator), name: "rawlineCaptcha")
            context.coordinator.handlesMessages = true
        }
        let web = WKWebView(frame: .zero, configuration: config)
        if watchToken {
            context.coordinator.watch(web)
        }
        web.load(URLRequest(url: url))
        return web
    }

    func updateUIView(_ web: WKWebView, context: Context) {}

    static func dismantleUIView(_ web: WKWebView, coordinator: Coordinator) {
        coordinator.timer?.invalidate()
        if coordinator.handlesMessages {
            web.configuration.userContentController.removeScriptMessageHandler(forName: "rawlineCaptcha")
        }
    }

    /// The handler the page's frames post the token to, without the content controller keeping the coordinator.
    final class WeakMessageHandler: NSObject, WKScriptMessageHandler {
        weak var coordinator: Coordinator?
        init(_ coordinator: Coordinator) { self.coordinator = coordinator }
        func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
            guard let body = message.body as? [String: Any], let token = body["token"] as? String else { return }
            coordinator?.deliver(token, profile: body["profile"] as? [String: Any])
        }
    }

    final class Coordinator {
        let finish: (String) -> Void
        var timer: Timer?
        var handlesMessages = false
        private var done = false

        init(finish: @escaping (String) -> Void) { self.finish = finish }

        private var aimed = false
        private var started = Date()

        /// The automatic attempt (RawlineMobile's automatic captcha sheet): once the "I'm not a robot" checkbox
        /// shows, it is pressed after the original's pauses; a slider is left to the user.
        private func aim(_ web: WKWebView) {
            guard !aimed, Date().timeIntervalSince(started) < 25 else { return }
            web.evaluateJavaScript(CaptchaWebView.checkbox) { [weak self, weak web] value, _ in
                guard let self, let web, !self.aimed, let label = value as? [Double], label.count == 4 else {
                    if (value as? String) == "manual" { self?.aimed = true }
                    return
                }
                self.aimed = true
                let x = label[0] + label[2] * Double.random(in: 0.15...0.85)
                let y = label[1] + label[3] * Double.random(in: 0.25...0.75)
                let delay = Double.random(in: 1.07...1.88)
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak web] in
                    web?.evaluateJavaScript(CaptchaWebView.press(x: x, y: y, holdMs: Int.random(in: 80...180)))
                }
            }
        }

        /// The token, once: from a frame's message or from the main frame's poll below.
        func deliver(_ token: String, profile: [String: Any]?) {
            guard !done, !token.isEmpty, !token.contains("|"), !token.contains("\n") else { return }
            done = true
            timer?.invalidate()
            CapturedCaptchaProfile.save(profile)
            finish(token)
        }

        func watch(_ web: WKWebView) {
            started = Date()
            timer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self, weak web] _ in
                guard let self, let web, !self.done else { return }
                self.aim(web)
                web.evaluateJavaScript("window.__rawlineCaptchaToken || null") { value, _ in
                    guard let token = value as? String, !token.isEmpty, !self.done else { return }
                    web.evaluateJavaScript("window.__rawlineCaptchaProfile || null") { profile, _ in
                        self.deliver(token, profile: profile as? [String: Any])
                    }
                }
            }
        }
    }
}

/// The browser identity VK's captcha page reported for this iPhone, written where the native transports'
/// automatic solver looks for it (vk_profile_captured.json in the extension's working directory; see
/// go/patches/carrierpatch.py captured_captcha). Kept only after a captcha that this identity passed;
/// a newer pass replaces it.
enum CapturedCaptchaProfile {
    static var url: URL { AppGroup.workingPath.appendingPathComponent("vk_profile_captured.json") }

    static func save(_ page: [String: Any]?) {
        guard let page, let device = page["device"] as? String, let fp = page["browser_fp"] as? String,
              let ua = page["ua"] as? String, !device.isEmpty, !fp.isEmpty, !ua.isEmpty,
              device.count < 16384, fp.count < 16384, ua.count < 1024 else { return }
        let entry: [String: Any] = ["device": device, "browser_fp": fp, "user_agent": ua,
                                    "captured_at": Date().timeIntervalSince1970]
        guard let data = try? JSONSerialization.data(withJSONObject: entry) else { return }
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}
