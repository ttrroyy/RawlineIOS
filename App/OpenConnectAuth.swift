import SwiftUI

/// The core's pending OpenConnect sign-in ({"Tag", "Challenge"}: adapter.OpenConnectAuthChallenge).
struct OpenConnectChallenge: Decodable, Identifiable {
    struct Choice: Decodable, Hashable {
        var value: String
        var label: String
        enum CodingKeys: String, CodingKey { case value = "Value", label = "Label" }
    }

    struct Field: Decodable, Hashable {
        var submissionKey: String?
        var name: String
        var label: String?
        var kind: String?
        var value: String?
        var options: [Choice]?
        enum CodingKeys: String, CodingKey {
            case submissionKey = "SubmissionKey", name = "Name", label = "Label", kind = "Kind", value = "Value", options = "Options"
        }

        var key: String { (submissionKey ?? "").isEmpty ? name : submissionKey! }
    }

    struct Form: Decodable { var fields: [Field]?; enum CodingKeys: String, CodingKey { case fields = "Fields" } }

    struct Browser: Decodable { var url: String?; enum CodingKeys: String, CodingKey { case url = "URL" } }

    struct Challenge: Decodable {
        var id: String
        var banner: String?
        var message: String?
        var error: String?
        var form: Form?
        var browser: Browser?
        enum CodingKeys: String, CodingKey {
            case id = "ID", banner = "Banner", message = "Message", error = "Error", form = "Form", browser = "Browser"
        }
    }

    var tag: String
    var challenge: Challenge
    var id: String { challenge.id }

    enum CodingKeys: String, CodingKey { case tag = "Tag", challenge = "Challenge" }
}

/// RawlineMobile's OpenConnectAuthDialog: the server's form (login, password, OTP, group choice) answered in place.
/// A sign-in that needs a browser (SAML/SSO) cannot be done from here: it is cancelled with an explanation.
struct OpenConnectAuthView: View {
    let challenge: OpenConnectChallenge
    let done: ([String: String], Bool) -> Void
    @State private var values: [String: String] = [:]

    private var fields: [OpenConnectChallenge.Field] {
        (challenge.challenge.form?.fields ?? []).filter { ($0.kind ?? "") != "hidden" }
    }

    var body: some View {
        NavigationStack {
            Form {
                if let banner = challenge.challenge.banner, !banner.isEmpty { Section { Text(banner).font(.callout) } }
                if let message = challenge.challenge.message, !message.isEmpty { Section { Text(message) } }
                if let error = challenge.challenge.error, !error.isEmpty {
                    Section { Text(error).foregroundStyle(.red) }
                }
                if challenge.challenge.browser != nil || challenge.challenge.form == nil {
                    Section {
                        Text("Этот сервер требует входа через браузер (SSO). На iPhone такой вход пока не поддерживается — используйте логин и пароль или сертификат.")
                    }
                } else {
                    Section {
                        ForEach(fields, id: \.self) { field in
                            fieldView(field)
                        }
                    }
                }
            }
            .mobileForm()
            .navigationTitle("Вход OpenConnect")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Отмена") { done([:], true) } }
                if challenge.challenge.browser == nil, challenge.challenge.form != nil {
                    ToolbarItem(placement: .confirmationAction) { Button("Войти") { done(submission(), false) } }
                }
            }
        }
        .onAppear {
            for field in challenge.challenge.form?.fields ?? [] {
                values[field.key] = field.value ?? field.options?.first?.value ?? ""
            }
        }
        .interactiveDismissDisabled()
    }

    @ViewBuilder private func fieldView(_ field: OpenConnectChallenge.Field) -> some View {
        let title = (field.label ?? "").isEmpty ? field.name : field.label!
        let binding = Binding(get: { values[field.key] ?? "" }, set: { values[field.key] = $0 })
        switch field.kind ?? "" {
        case "password":
            SecureField(title, text: binding).textContentType(.password)
        case "select":
            ChoiceRow(Text(verbatim: title), selection: binding,
                      options: (field.options ?? []).map { (Text(verbatim: $0.label.isEmpty ? $0.value : $0.label), $0.value) })
        default:
            TextField(title, text: binding)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textContentType(field.name.lowercased().contains("user") ? .username : nil)
        }
    }

    private func submission() -> [String: String] {
        var out: [String: String] = [:]
        for field in challenge.challenge.form?.fields ?? [] { out[field.key] = values[field.key] ?? field.value ?? "" }
        return out
    }
}
