import CryptoKit
import Foundation
import RawlineCore
import UIKit

/// A subscription's filter by exit country (Rawline's group setting): "HK,JP" keeps only those, "!RU" removes one.
struct CountryRules {
    private var only: Set<String> = []
    private var never: Set<String> = []

    var isEmpty: Bool { only.isEmpty && never.isEmpty }

    /// nil: an entry is no two-letter code.
    init?(_ text: String) {
        for part in text.uppercased().split(whereSeparator: { ",; \n".contains($0) }) {
            let drop = part.hasPrefix("!")
            let code = Self.code(String(drop ? part.dropFirst() : part))
            guard code.count == 2, code.allSatisfy({ $0.isASCII && $0.isLetter }) else { return nil }
            if drop { never.insert(code) } else { only.insert(code) }
        }
    }

    static func code(_ country: String) -> String {
        let code = country.trimmingCharacters(in: .whitespaces).uppercased()
        return code == "UK" ? "GB" : code
    }

    /// An unknown country passes: a server that did not answer the test is not thrown away for it.
    func accepts(_ country: String) -> Bool {
        let code = Self.code(country)
        if code.isEmpty { return true }
        return !never.contains(code) && (only.isEmpty || only.contains(code))
    }
}

/// The exit countries found so far, by what the server is (its link or JSON): an update that brings the same server
/// again neither tests it anew nor lets it back in.
@MainActor
enum ExitCountries {
    private static let store = "exit-countries"
    private static let most = 5000

    static func key(of profile: StoredProfile) -> String {
        var text = profile.json
        if let link = profile.link, !link.isEmpty {
            // The name is no part of the server: providers write traffic and dates there. In JSON a "#" is part of a value.
            text = link.split(separator: "#", maxSplits: 1).first.map(String.init) ?? link
        }
        return SHA256.hash(data: Data(text.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
    }

    static var known: [String: String] { UserDefaults.standard.dictionary(forKey: store) as? [String: String] ?? [:] }

    static func remember(_ fresh: [String: String]) {
        guard !fresh.isEmpty else { return }
        var all = known
        // Some of the old ones go, not all: each would be tested anew.
        let old = all.keys.filter { fresh[$0] == nil }
        for key in old.prefix(max(0, old.count + fresh.count - most)) { all[key] = nil }
        all.merge(fresh) { $1 }
        UserDefaults.standard.set(all, forKey: store)
    }

    /// The servers without those already known to be in a wrong country, and how many those were. All stay when none of
    /// the known ones fits: a mistyped code (applyCountries).
    static func fitting(_ profiles: [StoredProfile], _ countries: String?, keeping running: UUID?) -> ([StoredProfile], Int) {
        guard let countries, let rules = CountryRules(countries), !rules.isEmpty else { return (profiles, 0) }
        let known = self.known
        let tested = profiles.filter { !$0.isGroup && known[key(of: $0)] != nil }
        let out = Set(tested.filter { !rules.accepts(known[key(of: $0)] ?? "") }.map(\.id))
        guard out.count < tested.count else { return (profiles, 0) }
        let kept = profiles.filter { !out.contains($0.id) || $0.id == running }
        return (kept, profiles.count - kept.count)
    }

    /// Finds the countries of those not known yet, in the app process like the ping.
    static func find(_ profiles: [StoredProfile], settings: String) async {
        let known = self.known
        // The tunnel's own session is left alone; an auto selector or a chain has the exit of its servers.
        let list = profiles.filter { $0.supported && !$0.native && $0.type != "urltest" && known[key(of: $0)] == nil && !ProfileStore.heldByTunnel($0) }
        for start in stride(from: 0, to: list.count, by: 50) {
            if Task.isCancelled { return }
            let batch = Array(list[start..<min(start + 50, list.count)])
            let json = "[" + batch.map(\.json).joined(separator: ",") + "]"
            let found: [Int: String] = await withCheckedContinuation { continuation in
                let callback = CountryCallback { continuation.resume(returning: $0) }
                Task.detached {
                    var error: NSError?
                    if !RliosIPTest(json, settings, callback, &error) { callback.onDone() }
                }
            }
            remember(Dictionary(found.map { (key(of: batch[$0.key]), $0.value) }, uniquingKeysWith: { a, _ in a }))
        }
    }
}

/// rlios.IPTestCallback for a batch: the countries, once all have answered.
private final class CountryCallback: NSObject, RliosIPTestCallbackProtocol {
    private let lock = NSLock()
    private var found: [Int: String] = [:]
    private var finish: (([Int: String]) -> Void)?

    init(_ finish: @escaping ([Int: String]) -> Void) { self.finish = finish }

    func onResult(_ index: Int32, ip: String?, countryCode: String?, err: String?) {
        guard (err ?? "").isEmpty, let code = countryCode, code.count == 2 else { return }
        lock.lock()
        found[Int(index)] = code.uppercased()
        lock.unlock()
    }

    func onDone() {
        lock.lock()
        let (result, finish) = (found, self.finish)
        self.finish = nil
        lock.unlock()
        finish?(result)
    }
}

extension ProfileStore {
    /// After an update: the servers outside the subscription's countries go. In the background only by what is already
    /// known, as iOS gives a refresh seconds. Returns how many went; nil: none of the tested fits, and all stay.
    func applyCountries(_ id: UUID) async -> Int? {
        guard let sub = db.subscriptions.first(where: { $0.id == id }), let text = sub.countries,
              let rules = CountryRules(text), !rules.isEmpty else { return 0 }
        func members() -> [StoredProfile] { db.profiles.filter { $0.group == id.uuidString && $0.local != true && !$0.isGroup } }
        if UIApplication.shared.applicationState != .background {
            message = String(localized: "\(sub.name): проверяю страны серверов…")
            await ExitCountries.find(members(), settings: settings.json)
        }
        // Turned off or changed while the test ran.
        guard db.subscriptions.first(where: { $0.id == id })?.countries == text else { return 0 }
        let known = ExitCountries.known
        let tested = members().filter { known[ExitCountries.key(of: $0)] != nil }
        let out = tested.filter { !rules.accepts(known[ExitCountries.key(of: $0)] ?? "") }
        // None fits: a mistyped code, not a reason to empty the subscription.
        guard out.count < tested.count else {
            return out.isEmpty ? 0 : nil
        }
        return out.isEmpty ? 0 : remove(Set(out.map(\.id)))
    }
}
