import RawlineCore
import SwiftUI

/// What to ask before a profile whose link does not say which version its server runs connects (rlios/server_version.go).
struct ServerVersionQuestion: Identifiable {
    struct Option: Decodable { let value: String; let label: String }
    private struct Body: Decodable { let name: String; let versions: [Option] }

    let id = UUID()
    let profile: StoredProfile
    /// The server asked about: the profile itself or a hop of its chain.
    let name: String
    let options: [Option]
    /// The start that waits for the answer; nil when the version is only changed from the menu.
    let settings: VPNSettings?

    init?(_ profile: StoredProfile, settings: VPNSettings?) {
        guard let body = try? JSONDecoder().decode(Body.self, from: Data(RliosUnknownServerVersions(profile.json).utf8)) else { return nil }
        self.profile = profile
        self.settings = settings
        name = body.name
        options = body.versions
    }
}

extension StoredProfile {
    /// The profile with its server's version undecided again, for the menu; nil when its protocol has one version.
    var withoutVersion: StoredProfile? {
        guard native else { return nil }
        let json = RliosForgetServerVersion(self.json)
        guard !json.isEmpty else { return nil }
        var copy = self
        copy.json = json
        return copy
    }
}

/// The window with the versions; the answer stays in the profile, also after the subscription's updates.
struct ServerVersionDialog: ViewModifier {
    @EnvironmentObject private var store: ProfileStore
    @EnvironmentObject private var vpn: VPNController

    func body(content: Content) -> some View {
        content.confirmationDialog("Версия сервера", isPresented: Binding(get: { vpn.versionQuestion != nil }, set: { if !$0 { vpn.versionQuestion = nil } }),
                                   titleVisibility: .visible, presenting: vpn.versionQuestion) { question in
            ForEach(question.options, id: \.value) { option in
                Button(option.label) { answer(question, option.value) }
            }
            Button("Отмена", role: .cancel) {}
        } message: { question in
            Text(verbatim: question.name + "\n\n" + String(localized: "По ссылке не видно, с какой версией работает сервер, а между собой они несовместимы. Выберите версию: она сохранится в профиле и останется после обновления подписки."))
        }
    }

    private func answer(_ question: ServerVersionQuestion, _ version: String) {
        vpn.versionQuestion = nil
        do {
            guard let profile = try store.chooseVersion(of: question, version) else { return }
            if let settings = question.settings {
                Task { await vpn.connect(profile: profile, settings: settings) }
            } else if store.selected?.id == profile.id {
                vpn.reload(store)
            }
        } catch { vpn.lastError = error.localizedDescription }
    }
}
