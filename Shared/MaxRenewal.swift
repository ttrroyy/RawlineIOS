import CryptoKit
import Foundation

/// The file where the tunnel's TURN helper leaves a session the service renewed at its sign-in (qwdtt/turn_account.go's
/// acctRenewal): a 12-byte nonce and AES-256-GCM of {"token", "replaced": [SHA-256 of the tokens it stands in for]}.
/// Without it the renewed token would end with the tunnel and the account in the Keychain would go stale.
enum MaxRenewal {
    /// Named by its key: a tunnel still running on an earlier binding never writes over the file of the new one.
    static func file(key: String, in directory: URL) -> URL { directory.appendingPathComponent("renewed-" + hash(key).prefix(16)) }

    static func newKey() -> String { SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).base64EncodedString() } }

    /// The file's token when it continues `token`; nil for a foreign, damaged or already taken one.
    static func token(_ data: Data, key: String, continuing token: String) -> String? {
        struct Renewed: Decodable { var token: String; var replaced: [String] }
        guard let secret = Data(base64Encoded: key), secret.count == 32,
              let box = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: secret), authenticating: Data("rawline-max-session".utf8)),
              let renewed = try? JSONDecoder().decode(Renewed.self, from: plain),
              renewed.token != token, renewed.replaced.contains(hash(token)) else { return nil }
        return renewed.token
    }

    private static func hash(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
