import AuthenticationServices
import Foundation

/// Apple's types for an exported credential, flattened to what src/import/export.ts reads.
///
/// Built field by field from the typed values rather than by encoding Apple's
/// structs, so the app depends on their documented properties and not on how
/// they happen to be written as JSON. No Expo imports: CI type-checks this
/// file on its own against the iOS SDK.
@available(iOS 26.0, *)
enum ExportReader {
  struct Out: Encodable {
    var exporter: String
    var items: [Item]
  }

  struct Item: Encodable {
    var urls: [String]
    var credentials: [Credential]
  }

  enum Credential: Encodable {
    case password(username: String, password: String)
    case totp(username: String, secret: Data, digits: Int, period: Int, algorithm: String)
    case passkey(id: Data, rpId: String, userHandle: Data, userName: String, key: Data)

    private enum Key: String, CodingKey {
      case type, username, password, secret, digits, period, algorithm, credentialId, rpId, userHandle, userName, key
    }

    func encode(to encoder: Encoder) throws {
      var c = encoder.container(keyedBy: Key.self)
      switch self {
      case .password(let username, let password):
        try c.encode("password", forKey: .type)
        try c.encode(username, forKey: .username)
        try c.encode(password, forKey: .password)
      case .totp(let username, let secret, let digits, let period, let algorithm):
        try c.encode("totp", forKey: .type)
        try c.encode(username, forKey: .username)
        try c.encode(ExportReader.b64u(secret), forKey: .secret)
        try c.encode(digits, forKey: .digits)
        try c.encode(period, forKey: .period)
        try c.encode(algorithm, forKey: .algorithm)
      case .passkey(let id, let rpId, let userHandle, let userName, let key):
        try c.encode("passkey", forKey: .type)
        try c.encode(ExportReader.b64u(id), forKey: .credentialId)
        try c.encode(rpId, forKey: .rpId)
        try c.encode(ExportReader.b64u(userHandle), forKey: .userHandle)
        try c.encode(userName, forKey: .userName)
        try c.encode(ExportReader.b64u(key), forKey: .key)
      }
    }
  }

  static func json(_ data: ASExportedCredentialData) throws -> String {
    let items = data.accounts.flatMap(\.items).map { item in
      Item(
        urls: item.scope?.urls.map(\.absoluteString) ?? [],
        credentials: item.credentials.compactMap(credential)
      )
    }
    let out = Out(exporter: data.exporterDisplayName, items: items.filter { !$0.credentials.isEmpty })
    return String(decoding: try JSONEncoder().encode(out), as: UTF8.self)
  }

  /// Logins only. Cards, notes, Wi-Fi and the rest are never passed on.
  private static func credential(_ c: ASImportableCredential) -> Credential? {
    switch c {
    case .basicAuthentication(let login):
      return .password(username: login.userName?.value ?? "", password: login.password?.value ?? "")
    case .totp(let code):
      return .totp(
        username: code.userName ?? "",
        secret: code.secret,
        digits: Int(code.digits),
        period: Int(code.period),
        algorithm: name(code.algorithm)
      )
    case .passkey(let passkey):
      return .passkey(
        id: passkey.credentialID,
        rpId: passkey.relyingPartyIdentifier,
        userHandle: passkey.userHandle,
        userName: passkey.userName,
        key: passkey.key
      )
    default:
      return nil
    }
  }

  private static func name(_ algorithm: ASImportableCredential.TOTP.Algorithm) -> String {
    switch algorithm {
    case .sha1: return "SHA1"
    case .sha256: return "SHA256"
    case .sha512: return "SHA512"
    default: return "unknown"  // listed as not importable, never guessed
    }
  }

  static func b64u(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}
