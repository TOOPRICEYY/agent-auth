import CryptoKit
import ExpoModulesCore
import Foundation
import LocalAuthentication
import Security

/// Agent passkeys made and kept in the Secure Enclave (agent-auth enclave mode).
///
/// The private key is generated inside the Enclave and never exists outside
/// it. What the keychain stores is the Enclave's own wrapped handle, which only
/// this device's Enclave can use. Every signature needs Face ID (or Touch ID)
/// with the biometrics enrolled when the key was made: enrolling another face
/// or finger makes the key unusable, so nobody can add themselves as a signer.
public final class EnclavePasskeysModule: Module {
  static let service = "com.gabrielprice.agentauth.passkeys"

  public func definition() -> ModuleDefinition {
    Name("EnclavePasskeys")

    Function("isAvailable") { () -> Bool in
      SecureEnclave.isAvailable
    }

    AsyncFunction("create") { (credentialId: String) -> String in
      guard SecureEnclave.isAvailable else { throw NoEnclaveException() }
      guard Self.read(credentialId) == nil else { throw KeyExistsException() }
      let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: try Self.accessControl())
      try Self.store(credentialId, key.dataRepresentation)
      return Self.b64u(key.publicKey.x963Representation)
    }

    AsyncFunction("sign") { (credentialId: String, message: String, reason: String) -> String in
      guard let blob = Self.read(credentialId) else { throw NoKeyException() }
      guard let data = Self.unb64u(message) else { throw BadInputException() }
      // The system draws this prompt, not the app; `reason` names the site so
      // the prompt and the approval screen can be compared.
      let context = LAContext()
      context.localizedReason = reason
      defer { context.invalidate() }
      do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
        // Hashes with SHA-256 itself, as ES256 requires.
        return Self.b64u(try key.signature(for: data).derRepresentation)
      } catch {
        if Self.cancelled(error) { throw CancelledException() }
        throw error
      }
    }

    // `sign`, and in the same Face ID an entry of expo-secure-store that is
    // behind one too: the approver keys that sign the answer (OnePrompt.swift).
    AsyncFunction("signReading") {
      (credentialId: String, message: String, reason: String, item: String) async throws -> [String: String] in
      guard let blob = Self.read(credentialId) else { throw NoKeyException() }
      guard let data = Self.unb64u(message) else { throw BadInputException() }
      do {
        let out = try await OnePrompt.sign(blob: blob, message: data, readingItem: item, reason: reason)
        var answer = ["signature": Self.b64u(out.signature)]
        answer["secret"] = out.secret
        return answer
      } catch {
        if Self.cancelled(error) { throw CancelledException() }
        throw NotSharedException()
      }
    }

    AsyncFunction("remove") { (credentialId: String) in
      SecItemDelete(Self.query(credentialId) as CFDictionary)
    }
  }

  static func accessControl() throws -> SecAccessControl {
    let biometry = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    let flags: SecAccessControlCreateFlags =
      biometry ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage, .userPresence]
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
    else { throw AccessControlException() }
    return access
  }

  static func query(_ account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
  }

  static func read(_ account: String) -> Data? {
    var q = query(account)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var out: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
    return out as? Data
  }

  static func store(_ account: String, _ data: Data) throws {
    var q = query(account)
    q[kSecValueData as String] = data
    // Never in a backup, never on another device: the handle is useless there anyway.
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(q as CFDictionary, nil)
    guard status == errSecSuccess else { throw KeychainException(status) }
  }

  static func cancelled(_ error: Error) -> Bool {
    var current: NSError? = error as NSError
    while let e = current {
      let codes: [LAError.Code] = [.userCancel, .appCancel, .systemCancel, .authenticationFailed]
      if e.domain == LAErrorDomain, codes.contains(where: { $0.rawValue == e.code }) { return true }
      current = e.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return false
  }

  static func b64u(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func unb64u(_ text: String) -> Data? {
    var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    s += String(repeating: "=", count: (4 - s.count % 4) % 4)
    return Data(base64Encoded: s)
  }
}

final class CancelledException: Exception {
  override var reason: String { "cancelled" }
}

final class NotSharedException: Exception {
  override var reason: String { "one Face ID could not cover both" }
}

final class NoEnclaveException: Exception {
  override var reason: String { "this device has no Secure Enclave" }
}

final class KeyExistsException: Exception {
  override var reason: String { "a key with this credential id already exists" }
}

final class NoKeyException: Exception {
  override var reason: String { "this iPhone does not hold that passkey" }
}

final class BadInputException: Exception {
  override var reason: String { "the message to sign is not base64url" }
}

final class AccessControlException: Exception {
  override var reason: String { "could not set the key's Face ID requirement" }
}

final class KeychainException: GenericException<OSStatus> {
  override var reason: String { "keychain error \(param)" }
}
