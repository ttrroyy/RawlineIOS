import Foundation
import Network
import NetworkExtension
import os
import RawlineCore
import UserNotifications

/// Runs RawlineCore (sing-box + Xray, and stage by stage the Rawline native transports, all linked
/// in-process: an extension cannot start child processes) for the config the app wrote.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    /// Read from NetworkExtension's queue, the path and captcha queues and the start/stop workers:
    /// always through `state`.
    private let state = NSLock()
    private var currentTunnel: RliosTunnel?
    private var stopping = false
    private var tunnel: RliosTunnel? {
        state.lock()
        defer { state.unlock() }
        return currentTunnel
    }
    private let powerQueue = DispatchQueue(label: "app.rawline.ios.power", qos: .userInitiated)
    private var pathMonitor: NWPathMonitor?
    /// The last network the core was told of (see startPathMonitor); touched only on the path queue.
    private var lastPathIdentity: String?
    private var lastPathFamilies = (v4: false, v6: false)
    private let log = TunnelLog()
    private var captchaTimer: DispatchSourceTimer?
    private var notifiedCaptcha = ""

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try self.start()
                completionHandler(nil)
            } catch {
                self.abandonStart()
                self.log.write("start failed: \(error.localizedDescription)")
                self.log.sessionEnded()
                // iOS shows the app only its own general text for it: the reason goes over in a file.
                try? Data(error.localizedDescription.utf8).write(to: AppGroup.startErrorFile, options: .atomic)
                completionHandler(error)
            }
        }
    }

    /// The core has closed what it opened: nothing may go on reporting networks to it or answer the app for it.
    private func abandonStart() {
        state.lock()
        let monitor = pathMonitor
        currentTunnel = nil
        pathMonitor = nil
        state.unlock()
        monitor?.cancel()
    }

    private func start() throws {
        log.sessionStarted()
        try? FileManager.default.removeItem(at: AppGroup.startErrorFile)
        let config = try String(contentsOf: AppGroup.activeConfigFile, encoding: .utf8)
        var error: NSError?
        guard let tunnel = RliosNewTunnel(TunnelHost(provider: self, log: log),
                                          AppGroup.basePath.path, AppGroup.workingPath.path, AppGroup.tempPath.path,
                                          false, &error) else {
            throw error ?? TunnelError("core setup failed")
        }
        state.lock()
        guard !stopping else {
            state.unlock()
            throw TunnelError("stopped while starting")
        }
        currentTunnel = tunnel
        state.unlock()
        // Before the core starts: it reads the default interface while it sets up.
        startPathMonitor()
        log.write("starting \(RliosCoreVersion())")
        try tunnel.start(config)
        state.lock()
        let stopped = stopping
        state.unlock()
        if stopped {
            // stopTunnel ran while the core started: its stop may have come first.
            try? tunnel.stop()
            throw TunnelError("stopped while starting")
        }
        log.write("started")
        // What iOS itself still allows this process before it kills it: with the footprint, the real limit.
        log.write("память: iOS даёт расширению ещё \(os_proc_available_memory() >> 20) МБ")
        startCaptchaWatch()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        state.lock()
        stopping = true
        let tunnel = currentTunnel
        currentTunnel = nil
        let timer = captchaTimer, monitor = pathMonitor
        captchaTimer = nil
        pathMonitor = nil
        state.unlock()
        timer?.cancel()
        monitor?.cancel()
        // A transport that hangs while closing must not hold the stop: iOS would wait out its own
        // timeouts (~25 s) before the user sees Disconnected (vk-turn-proxy-ios does the same).
        let lock = NSLock()
        var done = false
        let finish: (String) -> Void = { [log] how in
            lock.lock()
            let first = !done
            done = true
            lock.unlock()
            guard first else { return }
            log.write("stopped (\(reason.rawValue), \(how))")
            log.sessionEnded()
            completionHandler()
        }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 3) { finish("safety timeout") }
        DispatchQueue.global(qos: .userInitiated).async {
            try? tunnel?.stop()
            finish("closed")
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        guard let tunnel else {
            completionHandler()
            return
        }
        // The Go core serializes lifecycle calls with startup and shutdown. Never make
        // NetworkExtension wait on that lock indefinitely, but preserve sleep/wake order.
        let completion = SleepCompletion(completionHandler)
        let complete: @Sendable () -> Void = { completion.finish() }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 1, execute: complete)
        powerQueue.async {
            tunnel.sleep()
            complete()
        }
    }

    override func wake() {
        guard let tunnel else { return }
        powerQueue.async { tunnel.wake() }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let message = String(decoding: messageData, as: UTF8.self)
        switch message {
        case "memory":
            completionHandler?(tunnel.map { Data($0.memoryStatus().utf8) })
        case "auto-select":
            completionHandler?(tunnel.map { Data($0.autoSelectStates().utf8) })
        case "transport":
            // The native transports' stage, workers and restarts (rlios TransportStatus).
            completionHandler?(tunnel.map { Data($0.transportStatus().utf8) })
        case "captcha":
            // A native VK transport's "CAPTCHA_SOLVE|mode|redirect_uri|session" line, or empty.
            completionHandler?(tunnel.map { Data($0.pendingCaptcha().utf8) })
        case "openconnect-auth":
            completionHandler?(tunnel.map { Data($0.openConnectAuth().utf8) })
        case _ where message.hasPrefix("openconnect-reply:"):
            // {"tag", "id", "values", "cancel"}
            var reply = "ok"
            if let data = String(message.dropFirst("openconnect-reply:".count)).data(using: .utf8),
               let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let tag = object["tag"] as? String, let id = object["id"] as? String {
                let values = (try? JSONSerialization.data(withJSONObject: object["values"] as? [String: String] ?? [:]))
                    .map { String(decoding: $0, as: UTF8.self) } ?? "{}"
                do {
                    try tunnel?.replyOpenConnectAuth(tag, challengeID: id, valuesJSON: values, cancel: object["cancel"] as? Bool ?? false)
                } catch {
                    reply = error.localizedDescription
                }
            }
            completionHandler?(Data(reply.utf8))
        case _ where message.hasPrefix("captcha-result:"):
            try? tunnel?.submitCaptcha(String(message.dropFirst("captcha-result:".count)))
            completionHandler?(nil)
        default:
            completionHandler?(nil)
        }
    }

    /// A native transport waiting for a captcha while the app is in the background: one local notification
    /// per request, which opens the app, where the home screen shows the captcha.
    private func startCaptchaWatch() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "app.rawline.ios.captcha"))
        timer.schedule(deadline: .now() + 3, repeating: 3, leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            guard let self, let line = self.tunnel?.pendingCaptcha() else { return }
            if line.isEmpty {
                self.notifiedCaptcha = ""
                return
            }
            guard line != self.notifiedCaptcha else { return }
            self.notifiedCaptcha = line
            let content = UNMutableNotificationContent()
            content.title = "Rawline: нужна проверка"
            content.body = "Транспорт ждёт капчу. Откройте приложение, чтобы её пройти."
            content.sound = .default
            UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "captcha", content: content, trigger: nil))
        }
        state.lock()
        guard !stopping else {
            state.unlock()
            // A source is created suspended, and releasing a suspended one traps (EXC_BREAKPOINT): cancel it,
            // then resume it so it can go.
            timer.cancel()
            timer.resume()
            return
        }
        captchaTimer = timer
        state.unlock()
        timer.resume()
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        var fresh = true
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, let tunnel = self.tunnel else { return }
            if fresh { // a start that failed in this process told another core
                fresh = false
                self.lastPathIdentity = nil
                self.lastPathFamilies = (v4: false, v6: false)
            }
            // NWPathMonitor fires for flag flips too (DNS, IPv6, expensive) and repeats itself on one
            // transition; each call resets every connection in the core. Only a real change counts: the
            // interface or its gateway, or the network coming back after a loss (vk-turn-proxy-ios's
            // essential-identity gate). Our own utun shows up as "other" and is never a change.
            guard path.status == .satisfied else {
                // The native transports hear it once (RawlineMobile's CONNECTION_OFFLINE).
                if self.lastPathIdentity != "unsatisfied" {
                    self.log.write("network lost")
                    tunnel.networkLost()
                }
                self.lastPathIdentity = "unsatisfied"
                return
            }
            guard let iface = path.availableInterfaces.first(where: { $0.type != .other && $0.type != .loopback }) else { return }
            let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
            let identity = "\(iface.name)#\(iface.index) gw=\(gateways)"
            // A network that lost IPv4 or IPv6 (Wi-Fi to an IPv6-only hotspot on the same interface) is another
            // network to the connections made on it; IPv6 that comes up a moment after joining breaks none.
            let lost = self.lastPathFamilies.v4 && !path.supportsIPv4 || self.lastPathFamilies.v6 && !path.supportsIPv6
            self.lastPathFamilies = (path.supportsIPv4, path.supportsIPv6)
            guard lost || identity != self.lastPathIdentity else { return }
            let first = self.lastPathIdentity == nil
            self.lastPathIdentity = identity
            self.log.write(first ? "network: \(identity)" : "network changed: \(identity)")
            // A SOCKS proxy "through the network's gateway" is dialled there: the addresses alone.
            tunnel.setGateways(path.gateways.compactMap { endpoint -> String? in
                guard case .hostPort(let host, _) = endpoint else { return nil }
                switch host {
                case .ipv4(let address): return "\(address)"
                case .ipv6(let address): return "\(address)"
                default: return nil
                }
            }.joined(separator: ","))
            tunnel.updateDefaultInterface(iface.name, index: Int32(iface.index),
                                          expensive: path.isExpensive, constrained: path.isConstrained)
        }
        state.lock()
        guard !stopping else {
            state.unlock()
            return
        }
        pathMonitor = monitor
        state.unlock()
        monitor.start(queue: DispatchQueue(label: "app.rawline.ios.path"))
    }

    /// Called from Go (OpenTun) with rlios.NetworkSettings; blocks until NetworkExtension applied them.
    fileprivate func apply(_ settings: TunnelNetworkSettings) throws {
        let network = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        network.mtu = NSNumber(value: settings.mtu)
        if !settings.ipv4.isEmpty {
            let v4 = NEIPv4Settings(addresses: settings.ipv4.map(\.address),
                                    subnetMasks: settings.ipv4.map { ipv4Mask($0.prefix) })
            v4.includedRoutes = settings.ipv4Included.map { route4($0) }
            v4.excludedRoutes = settings.ipv4Excluded.map { route4($0) }
            network.ipv4Settings = v4
        }
        if !settings.ipv6.isEmpty {
            let v6 = NEIPv6Settings(addresses: settings.ipv6.map(\.address),
                                    networkPrefixLengths: settings.ipv6.map { NSNumber(value: $0.prefix) })
            v6.includedRoutes = settings.ipv6Included.map { route6($0) }
            v6.excludedRoutes = settings.ipv6Excluded.map { route6($0) }
            network.ipv6Settings = v6
        }
        if !settings.dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: settings.dnsServers)
            dns.matchDomains = [""]
            network.dnsSettings = dns
        }
        if let proxy = settings.httpProxy {
            let p = NEProxySettings()
            p.httpEnabled = true
            p.httpsEnabled = true
            p.httpServer = NEProxyServer(address: proxy.server, port: Int(proxy.port))
            p.httpsServer = NEProxyServer(address: proxy.server, port: Int(proxy.port))
            p.exceptionList = proxy.bypass
            if let match = proxy.match, !match.isEmpty { p.matchDomains = match }
            network.proxySettings = p
        }
        let result = SettingsResult()
        setTunnelNetworkSettings(network) { result.finish($0) }
        // The core holds its lock meanwhile: a completion iOS never delivers must not hold the stop too.
        try result.wait(seconds: 30)
    }

    private func route4(_ p: TunnelNetworkSettings.Prefix) -> NEIPv4Route {
        p.prefix == 0 ? NEIPv4Route.default() : NEIPv4Route(destinationAddress: p.address, subnetMask: ipv4Mask(p.prefix))
    }

    private func route6(_ p: TunnelNetworkSettings.Prefix) -> NEIPv6Route {
        p.prefix == 0 ? NEIPv6Route.default() : NEIPv6Route(destinationAddress: p.address, networkPrefixLength: NSNumber(value: p.prefix))
    }

    private func ipv4Mask(_ prefix: Int32) -> String {
        let bits: UInt32 = prefix <= 0 ? 0 : (prefix >= 32 ? UInt32.max : ~(UInt32.max >> UInt32(prefix)))
        return [24, 16, 8, 0].map { String((bits >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }
}

/// rlios.TunnelHost for gomobile. A separate object keeps the provider out of a Go-held reference cycle.
private final class TunnelHost: NSObject, RliosTunnelHostProtocol {
    private weak var provider: PacketTunnelProvider?
    private let log: TunnelLog

    init(provider: PacketTunnelProvider, log: TunnelLog) {
        self.provider = provider
        self.log = log
    }

    func applyNetworkSettings(_ settingsJSON: String?) throws {
        guard let provider else { throw TunnelError("provider gone") }
        let data = Data((settingsJSON ?? "{}").utf8)
        try provider.apply(JSONDecoder().decode(TunnelNetworkSettings.self, from: data))
    }

    func writeLog(_ level: Int32, message: String?) {
        log.write(message ?? "")
    }
}

/// rlios.NetworkSettings (go/rlios/tunnel_core.go).
struct TunnelNetworkSettings: Decodable {
    struct Prefix: Decodable {
        var address: String
        var prefix: Int32
    }

    struct HTTPProxy: Decodable {
        var server: String
        var port: Int32
        var bypass: [String]?
        var match: [String]?
    }

    var mtu: Int32
    var ipv4: [Prefix]
    var ipv6: [Prefix]
    var ipv4Included: [Prefix]
    var ipv4Excluded: [Prefix]
    var ipv6Included: [Prefix]
    var ipv6Excluded: [Prefix]
    var dnsServers: [String]
    var httpProxy: HTTPProxy?

    enum CodingKeys: String, CodingKey {
        case mtu, ipv4, ipv6
        case ipv4Included = "ipv4_included", ipv4Excluded = "ipv4_excluded"
        case ipv6Included = "ipv6_included", ipv6Excluded = "ipv6_excluded"
        case dnsServers = "dns_servers", httpProxy = "http_proxy"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mtu = try c.decodeIfPresent(Int32.self, forKey: .mtu) ?? 9000
        ipv4 = try c.decodeIfPresent([Prefix].self, forKey: .ipv4) ?? []
        ipv6 = try c.decodeIfPresent([Prefix].self, forKey: .ipv6) ?? []
        ipv4Included = try c.decodeIfPresent([Prefix].self, forKey: .ipv4Included) ?? []
        ipv4Excluded = try c.decodeIfPresent([Prefix].self, forKey: .ipv4Excluded) ?? []
        ipv6Included = try c.decodeIfPresent([Prefix].self, forKey: .ipv6Included) ?? []
        ipv6Excluded = try c.decodeIfPresent([Prefix].self, forKey: .ipv6Excluded) ?? []
        dnsServers = try c.decodeIfPresent([String].self, forKey: .dnsServers) ?? []
        httpProxy = try c.decodeIfPresent(HTTPProxy.self, forKey: .httpProxy)
    }
}

struct TunnelError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// Plain-text log in the app group, capped so it cannot grow the extension's footprint.
final class TunnelLog {
    private let queue = DispatchQueue(label: "app.rawline.ios.log")
    private let limit = 512 * 1024
    /// What stays of the log when it is over the limit, and of the sessions before at a start.
    private let kept = 192 * 1024
    private let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withTime, .withColonSeparatorInTime]
        return f
    }()

    /// Keeps the end of the log: iOS kills an extension over its memory limit without a word, and what led to it
    /// is only in the lines of the session before.
    func sessionStarted() {
        queue.sync {
            let running = AppGroup.tunnelRunningFile
            let killed = FileManager.default.fileExists(atPath: running.path)
            var log = tail(of: AppGroup.tunnelLogFile)
            if !log.isEmpty { log += "\n" }
            if killed {
                let memory = log.split(separator: "\n").last { $0.contains(" память: ") }
                log += "\(formatter.string(from: Date())) ПРОШЛЫЙ СЕАНС ОБОРВАЛСЯ: процесс VPN завершён без остановки "
                    + "(лимит памяти iOS, сбой или перезагрузка)."
                if let memory { log += " Последняя запись о памяти: \(memory)" }
                log += "\n"
            }
            log += "──────── новый сеанс \(Date().formatted(date: .numeric, time: .standard)) ────────\n"
            try? Data(log.utf8).write(to: AppGroup.tunnelLogFile)
            try? Data().write(to: running)
        }
    }

    func sessionEnded() {
        queue.sync { try? FileManager.default.removeItem(at: AppGroup.tunnelRunningFile) }
    }

    /// The last `kept` bytes of a file, from the start of a line.
    private func tail(of url: URL) -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? handle.close() }
        let size = (try? handle.seekToEnd()) ?? 0
        let from = size > UInt64(kept) ? size - UInt64(kept) : 0
        try? handle.seek(toOffset: from)
        let text = String(decoding: (try? handle.readToEnd()) ?? Data(), as: UTF8.self)
        guard from > 0, let line = text.firstIndex(of: "\n") else { return text }
        return String(text[text.index(after: line)...])
    }

    // Lines waiting for the queue: a burst of debug lines faster than the disk is cut instead of piling
    // up in the extension's 50 MB (ISO8601DateFormatter itself is thread-safe).
    private let pendingLock = NSLock()
    private var pending = 0
    private var dropped = 0

    func write(_ line: String) {
        pendingLock.lock()
        if pending >= 1000 {
            dropped += 1
            pendingLock.unlock()
            return
        }
        pending += 1
        let skipped = dropped
        dropped = 0
        pendingLock.unlock()
        // One line of a transport may be a whole answer of a server.
        let line = line.utf8.count > 4096 ? String(line.prefix(2000)) + "…" : line
        var text = "\(formatter.string(from: Date())) \(line)\n"
        if skipped > 0 { text = "… \(skipped) lines skipped\n" + text }
        queue.async { [text] in
            var text = text
            defer {
                self.pendingLock.lock()
                self.pending -= 1
                self.pendingLock.unlock()
            }
            let url = AppGroup.tunnelLogFile
            guard let handle = try? FileHandle(forWritingTo: url) else {
                try? Data(text.utf8).write(to: url)
                return
            }
            defer { try? handle.close() }
            let size = (try? handle.seekToEnd()) ?? 0
            if size > UInt64(self.limit) {
                text = "… начало журнала убрано\n" + self.tail(of: url) + text
                try? handle.truncate(atOffset: 0)
            }
            try? handle.write(contentsOf: Data(text.utf8))
        }
    }
}

/// The answer of setTunnelNetworkSettings, waited for with a deadline.
private final class SettingsResult: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var error: Error?

    func finish(_ error: Error?) {
        lock.lock()
        self.error = error
        lock.unlock()
        done.signal()
    }

    func wait(seconds: Int) throws {
        guard done.wait(timeout: .now() + .seconds(seconds)) == .success else {
            throw TunnelError("iOS не применила сетевые настройки туннеля за \(seconds) с")
        }
        lock.lock()
        defer { lock.unlock() }
        if let error { throw error }
    }
}

/// The provider's sleep completion may be delivered by the queue or by the deadline.
private final class SleepCompletion: @unchecked Sendable {
    private let lock = NSLock()
    private var handler: (() -> Void)?

    init(_ handler: @escaping () -> Void) { self.handler = handler }

    func finish() {
        lock.lock()
        let handler = self.handler
        self.handler = nil
        lock.unlock()
        handler?()
    }
}
