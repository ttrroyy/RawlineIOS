import RawlineCore
import SwiftUI
import UserNotifications

@main
struct RawlineApp: App {
    @StateObject private var store = ProfileStore.shared
    @StateObject private var vpn = VPNController()
    @Environment(\.scenePhase) private var scenePhase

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
                    Task { await store.autoUpdateSubscriptions() }
                }
                if phase == .background, !store.db.subscriptions.isEmpty { SubscriptionRefresh.schedule() }
            }
            .onOpenURL { url in
                // A file opened with Rawline (AirDrop, Files, "Open in"): an accounts profile goes to its
                // confirmed import, anything else to the usual import.
                if url.isFileURL {
                    let access = url.startAccessingSecurityScopedResource()
                    defer { if access { url.stopAccessingSecurityScopedResource() } }
                    guard let text = try? String(contentsOf: url, encoding: .utf8) else {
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
