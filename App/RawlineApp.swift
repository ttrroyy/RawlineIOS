import RawlineCore
import SwiftUI
import UserNotifications

@main
struct RawlineApp: App {
    @StateObject private var store = ProfileStore.shared
    @StateObject private var vpn = VPNController()
    @Environment(\.scenePhase) private var scenePhase
    @State private var opened = false

    /// The last used server, once a launch; nothing when the tunnel runs already or was never allowed.
    private func connectOnOpen() async {
        await vpn.load()
        guard vpn.status == .disconnected, let selected = store.selected, selected.supported else { return }
        await vpn.connect(profile: selected, settings: store.settings)
    }

    init() {
        // Device state of native transports (AIVPN's device key) is shared with the extension.
        RliosSetDataDir(AppGroup.basePath.path)
        // Relay import defaults apply while links and subscriptions are parsed in this process.
        RelayDefaults.apply()
        SubscriptionRefresh.register()
        // Pings and other tests from the app go out on the physical network, not through the tunnel.
        ProbeNetwork.start()
    }

    var body: some Scene {
        WindowGroup {
            // One home screen as on Android (MobileHomeFragment): settings, routing and the rest open from it.
            MobileHomeView()
                .mobileThemed()
            .environmentObject(store)
            .task {
                // The tunnel tells about a captcha it waits for with a local notification.
                _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            }
            .environmentObject(vpn)
            .onChange(of: scenePhase) { phase in
                if phase == .active {
                    store.reloadIfUnread()
                    TransferFile.sweep()
                    // Opened before the first unlock after a restart, the app found the Keychain closed.
                    for slot in VKAccountStore.available { try? VKAccountStore.slot(slot).reload() }
                    MAXAccountStore.shared.sweepRenewals()
                    let first = !opened
                    opened = true
                    Task {
                        // Connected before the updates: they then go through the tunnel, as while it runs.
                        if first, store.settings.connectOnOpen { await connectOnOpen() }
                        if first { await store.opened() } else { await store.autoUpdateSubscriptions() }
                        await RouteImports.shared.autoUpdate()
                    }
                }
                if phase == .background, !store.db.subscriptions.isEmpty { SubscriptionRefresh.schedule() }
            }
            // Wherever it changes, a restored backup included.
            .onChange(of: store.settings.killSwitch) { on in Task { await vpn.applyKillSwitch(on) } }
            .onChange(of: store.routeChanges) { _ in vpn.reload(store) }
            .onChange(of: store.stops) { _ in vpn.disconnect() }
            .onOpenURL { url in
                // A file opened with Rawline (AirDrop, Files, "Open in"): an accounts profile goes to its
                // confirmed import, anything else to the usual import.
                if url.isFileURL {
                    let access = url.startAccessingSecurityScopedResource()
                    defer { if access { url.stopAccessingSecurityScopedResource() } }
                    // A copy iOS made for this app (Documents/Inbox) is the app's to remove; it may hold tokens.
                    defer { if url.deletingLastPathComponent().lastPathComponent == "Inbox" { try? FileManager.default.removeItem(at: url) } }
                    guard let text = try? TransferFile.text(url) else {
                        store.message = String(localized: "Не удалось прочитать файл")
                        return
                    }
                    // A .rwlaccounts file is an accounts profile even when broken: the inbox says what is wrong.
                    if url.pathExtension.lowercased() == "rwlaccounts" || AccountImportInbox.isAccountsProfile(text) {
                        AccountImportInbox.shared.offer(text, delay: 0.3)
                    } else {
                        Task { await store.importText(text) }
                    }
                    return
                }
                // rawline://import?url=<subscription> or a share link opened with the app.
                Task { await store.importText(ImportLink.payload(from: url)) }
            }
        }
    }
}

enum ImportLink {
    static func payload(from url: URL) -> String {
        if url.scheme == "rawline",
           let item = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "url" }),
           let value = item.value {
            return value
        }
        return url.absoluteString
    }
}
