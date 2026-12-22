import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Two uses of one Face ID: signing with a passkey, and reading the approver
/// keys that sign the answer carrying it.
///
/// Both are in the keychain behind the same check, and the system asks once per
/// `LAContext`, so handing both the one context that was just authenticated
/// costs one prompt. Nothing about how either is stored changes.
///
/// Kept free of Expo so that the macOS CI job can type-check it against the iOS SDK.
enum OnePrompt {
  enum Failure: Error {
    /// The keychain wanted a prompt of its own for one of the two. The caller asks for each separately.
    case notShared
  }

  /// `item`: an entry expo-secure-store wrote with `requireAuthentication`. `secret` is nil if there is none.
  static func sign(blob: Data, message: Data, readingItem item: String, reason: String) async throws
    -> (signature: Data, secret: String?)
  {
    let context = LAContext()
    defer { context.invalidate() }
    // Only a face or a finger satisfies both entries; the passcode would not.
    _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    // From here a second prompt is a failure, not something to show.
    context.interactionNotAllowed = true

    let secret = try read(item, context)
    do {
      let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
      return (try key.signature(for: message).derRepresentation, secret)
    } catch {
      throw Failure.notShared
    }
  }

  /// expo-secure-store's own query (SecureStoreModule.swift, `query(with:options:requireAuthentication:)`).
  private static func read(_ item: String, _ context: LAContext) throws -> String? {
    let name = Data(item.utf8)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "app:auth",
      kSecAttrGeneric as String: name,
      kSecAttrAccount as String: name,
      kSecMatchLimit as String: kSecMatchLimitOne,
      kSecReturnData as String: true,
      kSecUseAuthenticationContext as String: context,
    ]
    var out: CFTypeRef?
    switch SecItemCopyMatching(query as CFDictionary, &out) {
    case errSecSuccess: return (out as? Data).flatMap { String(data: $0, encoding: .utf8) }
    case errSecItemNotFound: return nil
    default: throw Failure.notShared
    }
  }
}
