import AppIntents
import Foundation

/// Shortcuts, Siri and the Action button: connect the selected server, disconnect, toggle. They run in
/// the app process without opening it (RawlineMobile's Quick Settings tile and shortcuts).
struct ConnectIntent: AppIntent {
    static var title: LocalizedStringResource = "Подключить Rawline"
    static var description = IntentDescription("Подключает VPN к выбранному серверу.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNController()
        await vpn.load()
        return .result(dialog: await connectSelected(vpn))
    }
}

/// Connects the selected server (or the first one that runs) and says how it went.
@MainActor
private func connectSelected(_ vpn: VPNController) async -> IntentDialog {
    let db = ProfileDatabase.load()
    guard let profile = db.profiles.first(where: { $0.id == db.selected && $0.supported }) ?? db.profiles.first(where: \.supported) else {
        return "Нет сервера, к которому можно подключиться"
    }
    await vpn.connect(profile: profile, settings: VPNSettings.load())
    if vpn.versionQuestion != nil {
        return "Откройте Rawline, подключитесь к \(profile.name) и выберите версию сервера"
    }
    if let error = vpn.lastError {
        return "Не удалось подключиться: \(error)"
    }
    return "Подключение к \(profile.name)"
}

/// Waits for the stop: with the kill switch on, iOS first takes the settings that let the tunnel stay down.
@MainActor
private func stop(_ vpn: VPNController) async {
    vpn.disconnect()
    await vpn.stopped()
    for _ in 0..<30 where vpn.isActive { try? await Task.sleep(nanoseconds: 100_000_000) }
}

struct DisconnectIntent: AppIntent {
    static var title: LocalizedStringResource = "Отключить Rawline"
    static var description = IntentDescription("Отключает VPN.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNController()
        await vpn.load()
        await stop(vpn)
        return .result(dialog: "VPN отключён")
    }
}

struct ToggleIntent: AppIntent {
    static var title: LocalizedStringResource = "Переключить Rawline"
    static var description = IntentDescription("Включает VPN, если он выключен, и выключает, если включён.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNController()
        await vpn.load()
        if vpn.isActive {
            await stop(vpn)
            return .result(dialog: "VPN отключён")
        }
        return .result(dialog: await connectSelected(vpn))
    }
}

struct RawlineShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ToggleIntent(), phrases: ["Переключи \(.applicationName)", "Toggle \(.applicationName)"])
        AppShortcut(intent: ConnectIntent(), phrases: ["Подключи \(.applicationName)", "Connect \(.applicationName)"])
        AppShortcut(intent: DisconnectIntent(), phrases: ["Отключи \(.applicationName)", "Disconnect \(.applicationName)"])
    }
}
