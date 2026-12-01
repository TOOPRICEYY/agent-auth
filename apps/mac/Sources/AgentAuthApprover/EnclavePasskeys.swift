import ApproverCore
import CryptoKit
import Foundation
import LocalAuthentication

/// Agent passkeys made and kept in this Mac's Secure Enclave (enclave mode).
///
/// Same protection as the approver keys in EnclaveKeys.swift: generated inside
/// the Enclave, never readable, and usable only after Touch ID with the
/// fingerprints enrolled when the key was made. The keychain holds only the
/// Enclave's handle and the list of which site each key is for.
enum EnclavePasskeys {
    static let listAccount = "passkeys"
    static func keyAccount(_ credentialID: String) -> String { "passkey." + credentialID }

    static func list() -> [HeldPasskey] {
        guard let stored = Keychain.read(listAccount),
            let list = try? JSONDecoder().decode([HeldPasskey].self, from: stored.data)
        else { return [] }
        return list
    }

    static func save(_ list: [HeldPasskey]) throws {
        let data = try JSONEncoder().encode(list)
        Keychain.delete(listAccount)
        try Keychain.add(listAccount, data)
    }

    static func remember(_ passkey: HeldPasskey) throws {
        try save(list().filter { $0.credentialID != passkey.credentialID } + [passkey])
    }

    /// Deletes the key. The site still lists it; remove it there too.
    static func forget(_ credentialID: String) throws {
        Keychain.delete(keyAccount(credentialID))
        try save(list().filter { $0.credentialID != credentialID })
    }

    /// The Enclave, through the same authentication the approval just used,
    /// so one touch covers signing the passkey and signing the answer.
    struct Keys: PasskeyKeys {
        let context: LAContext

        func createKey(credentialID: String) throws -> Data {
            guard SecureEnclave.isAvailable else { throw EnclaveKeys.Problem.noSecureEnclave }
            let access = try EnclaveKeys.accessControl(EnclaveKeys.strengthAvailable)
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
            try Keychain.add(keyAccount(credentialID), key.dataRepresentation)
            return key.publicKey.x963Representation
        }

        func sign(credentialID: String, message: Data) throws -> Data {
            guard let blob = Keychain.read(keyAccount(credentialID)) else { throw CeremonyProblem.notHeld }
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob.data, authenticationContext: context)
                return try key.signature(for: message).derRepresentation
            } catch {
                throw EnclaveKeys.translate(error)
            }
        }
    }
}
