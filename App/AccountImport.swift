import AppIntents
import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

extension UTType {
    /// A Rawline accounts profile file (rawline-accounts.rwlaccounts): opens in Rawline from AirDrop and Files.
    static let rawlineAccounts = UTType(exportedAs: "app.rawline.ios.accounts", conformingTo: .json)
}

/// Every way an accounts profile comes in — the Shortcuts action, a file opened with Rawline, a QR code, the
/// clipboard, the file picker — ends here: the profile is checked whole, the user sees what goes into which
/// slot (and what it replaces) and confirms; only then is anything written. The question is a UIKit alert on
/// the topmost screen, so it shows whatever sheet is open.
@MainActor
final class AccountImportInbox: ObservableObject {
    static let shared = AccountImportInbox()
    /// Bumped after each import, for screens that list the accounts.
    @Published private(set) var revision = 0

    /// Offers text for import. fromClipboard: the clipboard is emptied after the import if it still holds it.
    func offer(_ text: String, fromClipboard: Bool = false, delay: Double = 0) {
        Task { @MainActor in
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            let plan: AccountTransfer.Plan
            do { plan = try AccountTransfer.plan(text) } catch {
                await self.show(title: "Аккаунты", message: error.localizedDescription)
                return
            }
            var message = plan.lines.joined(separator: "\n")
            if !plan.replacing.isEmpty {
                message += "\n\n" + String(localized: "Заменит аккаунт, который уже есть:") + "\n" + plan.replacing.joined(separator: "\n")
            }
            let alert = UIAlertController(title: String(localized: "Добавить аккаунты?"), message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: String(localized: "Отмена"), style: .cancel))
            alert.addAction(UIAlertAction(title: plan.replacing.isEmpty ? String(localized: "Добавить") : String(localized: "Заменить"),
                                          style: plan.replacing.isEmpty ? .default : .destructive) { _ in
                self.commit(text, fromClipboard: fromClipboard)
            })
            await self.present(alert)
        }
    }

    private func commit(_ text: String, fromClipboard: Bool) {
        do {
            let summary = try AccountTransfer.importText(text)
            revision += 1
            // The token does not stay in the clipboard (nor in Universal Clipboard) once it is in the Keychain.
            if fromClipboard, UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines) == text.trimmingCharacters(in: .whitespacesAndNewlines) {
                UIPasteboard.general.items = []
            }
            Task { await show(title: "Аккаунты", message: String(localized: "Импортировано: \(summary)")) }
        } catch {
            Task { await show(title: "Аккаунты", message: error.localizedDescription) }
        }
    }

    /// A message about the accounts on the topmost screen.
    func tell(_ message: String, delay: Double = 0) {
        Task { @MainActor in
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            await self.show(title: "Аккаунты", message: message)
        }
    }

    private func show(title: String, message: String) async {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .cancel))
        await present(alert)
    }

    /// On the topmost screen, once the app has one (a Shortcuts run opens the app as it starts).
    private func present(_ alert: UIViewController) async {
        for _ in 0..<40 {
            if let top = Self.topController(), !top.isBeingDismissed, !top.isBeingPresented {
                top.present(alert, animated: true)
                return
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    private static func topController() -> UIViewController? {
        let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .filter { $0.activationState == .foregroundActive }
            .flatMap(\.windows).first(where: \.isKeyWindow)
        var top = window?.rootViewController
        while let next = top?.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }

    /// A file opened with Rawline: an accounts profile goes here, anything else to the usual import.
    static func isAccountsProfile(_ text: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.hasPrefix("{") && t.contains("\"rawline_accounts\"")
    }
}

/// The Shortcuts action "Импортировать профиль аккаунтов Rawline": takes the profile's text (from a shortcut
/// that builds it) and opens Rawline, where the user confirms. Nothing is written without that answer.
struct ImportAccountsIntent: AppIntent {
    static var title: LocalizedStringResource = "Импортировать профиль аккаунтов Rawline"
    static var description = IntentDescription("Открывает Rawline и предлагает добавить аккаунты из профиля аккаунтов (JSON).")
    static var openAppWhenRun = true

    @Parameter(title: "Профиль аккаунтов (JSON)")
    var profile: String

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        // The "rawline_account" shortcut passes what its script found as it is, so the shortcut is two
        // actions with no branches: the profile, or ERROR:<what to do>, or AUTHORIZE:<url> (the script has
        // already sent Safari to that page).
        if profile.hasPrefix("ERROR:") {
            let text = String(profile.dropFirst(6))
            AccountImportInbox.shared.tell(text, delay: 0.3)
            let dialog: IntentDialog = "\(text)"
            return .result(dialog: dialog)
        }
        if profile.hasPrefix("AUTHORIZE:") {
            let text = String(localized: "В Safari открылась страница выдачи доступа. Нажмите «Разрешить», затем на открывшейся странице снова «Поделиться» → «rawline_account».")
            AccountImportInbox.shared.tell(text, delay: 0.3)
            let dialog: IntentDialog = "\(text)"
            return .result(dialog: dialog)
        }
        // Run without a web page (the ▶ button in Shortcuts, a widget): the script had nothing to read.
        if !profile.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
            let text = String(localized: "Команду запускают со страницы сервиса: откройте её в Safari и нажмите «Поделиться» → команду.")
            AccountImportInbox.shared.tell(text, delay: 0.3)
            let dialog: IntentDialog = "\(text)"
            return .result(dialog: dialog)
        }
        // A broken profile is said in Shortcuts at once.
        do { _ = try AccountTransfer.plan(profile) } catch {
            let dialog: IntentDialog = "\(error.localizedDescription)"
            return .result(dialog: dialog)
        }
        AccountImportInbox.shared.offer(profile, delay: 0.3)
        return .result(dialog: "Подтвердите добавление аккаунтов в Rawline")
    }
}
