import Foundation

/// Files shared by the app and the packet tunnel extension. Everything lives in the app group
/// container; nothing leaves the device.
enum AppGroup {
    static let identifier = "group.app.rawline.ios"
    static let tunnelBundleIdentifier = "app.rawline.ios.tunnel"

    static var container: URL {
        if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: identifier) {
            return url
        }
        // Unsigned CI and simulator builds have no group container.
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    static func directory(_ name: String) -> URL {
        let url = container.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static var basePath: URL { directory("core") }
    static var workingPath: URL { directory("work") }
    static var tempPath: URL { directory("tmp") }

    static var profilesFile: URL { container.appendingPathComponent("profiles.json") }
    static var settingsFile: URL { container.appendingPathComponent("settings.json") }
    /// The sing-box config the app built for the selected profile; the extension runs it.
    static var activeConfigFile: URL { container.appendingPathComponent("active-config.json") }
    /// Why the extension's last start failed, for the app to show (removed at the next start).
    static var startErrorFile: URL { container.appendingPathComponent("start-error.txt") }
    static var tunnelLogFile: URL { container.appendingPathComponent("tunnel.log") }
    /// Exists while a tunnel runs: found at a start, the extension before it did not stop by itself.
    static var tunnelRunningFile: URL { container.appendingPathComponent("tunnel.running") }
}
