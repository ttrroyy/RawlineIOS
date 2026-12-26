import Foundation
import NetworkExtension

/// Starts and stops the packet tunnel with the config the app last built (AppGroup.activeConfigFile), for
/// places without the core: the widget and the Control Center switch. The app itself builds a fresh
/// config through VPNController.
enum TunnelSwitch {
    static func manager() async throws -> NETunnelProviderManager? {
        try await NETunnelProviderManager.loadAllFromPreferences().first
    }

    static func isOn() async -> Bool {
        guard let status = try? await manager()?.connection.status else { return false }
        return [.connected, .connecting, .reasserting].contains(status)
    }

    static func set(_ on: Bool) async throws {
        guard let manager = try await manager() else {
            throw NSError(domain: "Rawline", code: 1, userInfo: [NSLocalizedDescriptionKey: "Подключитесь один раз из приложения"])
        }
        if on {
            guard FileManager.default.fileExists(atPath: AppGroup.activeConfigFile.path) else {
                throw NSError(domain: "Rawline", code: 2, userInfo: [NSLocalizedDescriptionKey: "Подключитесь один раз из приложения"])
            }
            // The kill switch (on-demand rules set by the app) comes back on with the tunnel.
            let guarded = manager.onDemandRules?.isEmpty == false && !manager.isOnDemandEnabled
            if !manager.isEnabled || guarded {
                manager.isEnabled = true
                if guarded { manager.isOnDemandEnabled = true }
                try await manager.saveToPreferences()
                // Starting right after a save without reading it back fails with "configuration is stale".
                try await manager.loadFromPreferences()
            }
            try manager.connection.startVPNTunnel()
        } else {
            // With it on, iOS would start the tunnel again at once.
            var refused: Error?
            if manager.isOnDemandEnabled {
                manager.isOnDemandEnabled = false
                do { try await manager.saveToPreferences() } catch { refused = error }
            }
            manager.connection.stopVPNTunnel()
            // Not saved, the rule holds and brings the tunnel back: no success to report (as VPNController.endTunnel).
            if let refused { throw refused }
        }
    }
}
