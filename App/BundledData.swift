import Foundation

/// The rule lists the build carries (Resources `rule-sets`, scripts/fetch_rulesets.sh), copied once per app version to
/// where the core reads them (rlios rule_sets.go, bundledRuleSetDir): routing by country works from the first start.
enum BundledRuleSets {
    /// The names of the lists in place; none when the build has none or the copy failed.
    static func install() -> [String]? {
        let files = FileManager.default
        guard let source = Bundle.main.url(forResource: "rule-sets", withExtension: nil),
              let lists = try? files.contentsOfDirectory(at: source, includingPropertiesForKeys: nil).filter({ $0.pathExtension == "srs" }),
              !lists.isEmpty else { return nil }
        let target = AppGroup.directory("core/rule-sets")
        let stamp = AppGroup.basePath.appendingPathComponent("rule-sets.stamp")
        let info = Bundle.main.infoDictionary
        let version = "\(info?["CFBundleVersion"] ?? "") \(info?["CFBundleShortVersionString"] ?? "")"
        let fresh = (try? String(contentsOf: stamp, encoding: .utf8)) == version
        var names: [String] = []
        for list in lists {
            let copy = target.appendingPathComponent(list.lastPathComponent)
            if !fresh || !files.fileExists(atPath: copy.path) {
                // Written whole or not at all: a tunnel may be reading the old one.
                guard let data = try? Data(contentsOf: list),
                      (try? data.write(to: copy, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])) != nil else { continue }
            }
            names.append(list.deletingPathExtension().lastPathComponent)
        }
        if names.count == lists.count { try? version.write(to: stamp, atomically: true, encoding: .utf8) }
        return names.sorted()
    }
}

/// The resolver lists the app comes with (Rawline's res/scanner).
enum ResolverLists: String, CaseIterable, Identifiable {
    case russia, iran, own

    var id: String { rawValue }

    var title: String {
        switch self {
        case .russia: return String(localized: "Россия")
        case .iran: return String(localized: "Иран")
        case .own: return String(localized: "Свой")
        }
    }

    var text: String {
        guard self != .own, let url = Bundle.main.url(forResource: "ip-lists", withExtension: nil)?
            .appendingPathComponent(rawValue + "-resolvers.txt") else { return "" }
        return (try? String(contentsOf: url, encoding: .utf8)) ?? ""
    }
}
