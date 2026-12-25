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

    /// One question at a time: each job waits for the one before it to be answered, so two quick imports
    /// never stack their alerts, and each plan is made after the import before it has been written.
    private var last: Task<Void, Never>?

    private func enqueue(_ job: @escaping @MainActor () async -> Void) {
        let previous = last
        last = Task { @MainActor in
            _ = await previous?.value
            await job()
        }
    }

    /// Accounts are added for a server: with none that takes TURN, a file or the Shortcuts action adds nothing
    /// and this says why. Accounts already added stay when their server is deleted.
    static var needsServer: String? {
        let store = ProfileStore.shared
        store.reloadIfUnread()
        guard !store.db.profiles.contains(where: TurnChoice.takes) else { return nil }
        return String(localized: "Сначала добавьте сервер, который работает через TURN. Затем откройте его: Изменить → Добавить TURN аккаунт.")
    }

    /// Offers text for import. fromClipboard: the clipboard is emptied after the import if nothing was
    /// copied since (its change count; reading the clipboard again would ask for paste permission again).
    func offer(_ text: String, fromClipboard: Bool = false, delay: Double = 0) {
        let clipboard = fromClipboard ? UIPasteboard.general.changeCount : nil
        enqueue { [weak self] in
            guard let self else { return }
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            if let reason = Self.needsServer {
                await self.ask(title: "Аккаунты", message: reason, buttons: [])
                return
            }
            let plan: AccountTransfer.Plan
            do { plan = try AccountTransfer.plan(text) } catch {
                await self.ask(title: "Аккаунты", message: error.localizedDescription, buttons: [])
                return
            }
            var message = plan.lines.joined(separator: "\n")
            if !plan.replacing.isEmpty {
                message += "\n\n" + String(localized: "Заменит аккаунт, который уже есть:") + "\n" + plan.replacing.joined(separator: "\n")
            }
            let confirm = plan.replacing.isEmpty ? String(localized: "Добавить") : String(localized: "Заменить")
            guard await self.ask(title: String(localized: "Добавить аккаунты?"), message: message,
                                 buttons: [(confirm, plan.replacing.isEmpty ? .default : .destructive)]) == 0 else { return }
            let result: String
            do {
                let summary = try AccountTransfer.importText(text)
                self.revision += 1
                // The token does not stay in the clipboard (nor in Universal Clipboard) once it is in the Keychain.
                if let clipboard, UIPasteboard.general.changeCount == clipboard {
                    UIPasteboard.general.items = []
                }
                result = String(localized: "Импортировано: \(summary)")
            } catch {
                result = error.localizedDescription
            }
            await self.ask(title: "Аккаунты", message: result, buttons: [])
        }
    }

    /// After a sign-in added or renewed an account.
    func changed() { revision += 1 }

    /// After an account was removed, or was not.
    func removed(_ done: Bool) {
        revision += 1
        if !done { tell(String(localized: "Не удалось удалить аккаунт: хранилище ключей iOS не ответило. Попробуйте ещё раз.")) }
    }

    /// A message about the accounts on the topmost screen.
    func tell(_ message: String, delay: Double = 0) {
        enqueue { [weak self] in
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            await self?.ask(title: "Аккаунты", message: message, buttons: [])
        }
    }

    /// Shows an alert and waits for its answer: the index of the button pressed, nil for Cancel / OK or when
    /// the app never had a screen to show it on. No buttons: a message with OK.
    @discardableResult
    private func ask(title: String, message: String, buttons: [(String, UIAlertAction.Style)]) async -> Int? {
        await withCheckedContinuation { (done: CheckedContinuation<Int?, Never>) in
            let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: buttons.isEmpty ? "OK" : String(localized: "Отмена"), style: .cancel) { _ in done.resume(returning: nil) })
            for (index, button) in buttons.enumerated() {
                alert.addAction(UIAlertAction(title: button.0, style: button.1) { _ in done.resume(returning: index) })
            }
            Task { @MainActor in
                if !(await self.present(alert)) { done.resume(returning: nil) }
            }
        }
    }

    /// On the topmost screen, once the app has one: a Shortcuts run or a file opens the app as it starts,
    /// which can take a while on a cold start.
    private func present(_ alert: UIViewController) async -> Bool {
        for _ in 0..<300 {
            if let top = Self.topController(), !top.isBeingDismissed, !top.isBeingPresented {
                top.present(alert, animated: true)
                return true
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return false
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
        let profile = self.profile.trimmingCharacters(in: .whitespacesAndNewlines)
        if profile.hasPrefix("ERROR:") {
            let text = String(profile.dropFirst(6))
            AccountImportInbox.shared.tell(text, delay: 0.3)
            let dialog: IntentDialog = "\(text)"
            return .result(dialog: dialog)
        }
        if profile.hasPrefix("AUTHORIZE:") {
            let text = String(localized: "В Safari открылась страница выдачи доступа. Нажмите «Разрешить», затем на открывшейся странице снова «Поделиться» → «rawline_account». Страница с ошибкой, например «405 Not Allowed», — это нормально: запустите «rawline_account» прямо на ней.")
            AccountImportInbox.shared.tell(text, delay: 0.3)
            let dialog: IntentDialog = "\(text)"
            return .result(dialog: dialog)
        }
        // Run without a web page (the ▶ button in Shortcuts, a widget): the script had nothing to read.
        if !profile.hasPrefix("{") {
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
        // Said in Shortcuts and, by the inbox, in Rawline.
        AccountImportInbox.shared.offer(profile, delay: 0.3)
        if let reason = AccountImportInbox.needsServer {
            let dialog: IntentDialog = "\(reason)"
            return .result(dialog: dialog)
        }
        return .result(dialog: "Подтвердите добавление аккаунтов в Rawline")
    }
}
