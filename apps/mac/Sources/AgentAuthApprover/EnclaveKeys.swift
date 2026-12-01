import ApproverCore
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The two keys that make this Mac an approver, held by the Secure Enclave.
///
/// Why the Enclave. A key in a file, or in the app's memory, can be copied by
/// anything that can read that file or that memory, and a copied key approves
/// from anywhere, forever. An Enclave key is generated inside a separate chip
/// and never leaves it: the app can only ask the chip to sign or to do a key
/// agreement, and the chip itself refuses unless the fingerprint sensor (wired
/// to the chip, not to macOS) has just reported a match. So neither this app,
/// nor an agent, nor root can approve without a finger on the sensor.
///
/// Two keys because one key should do one job: the signing key says yes or no
/// (ECDSA), the encryption key opens vault keys sealed to this Mac (ECDH).
struct EnclaveKeys {
    enum Strength: String {
        /// Touch ID, and only the fingerprints enrolled when the keys were made.
        case biometry = "Touch ID"
        /// No Touch ID on this Mac: the login password or an Apple Watch.
        /// Weaker, because a password can be typed by whoever knows it.
        case presence = "login password or Apple Watch"
    }

    enum Problem: Error {
        case noSecureEnclave
        case alreadyExist
        case missing
        case accessControl
    }

    static let signingAccount = "signing-key"
    static let encryptionAccount = "encryption-key"

    let signingBlob: Data
    let encryptionBlob: Data
    let place: Keychain.Place
    /// Uncompressed points, base64url: what the computer learns at pairing.
    let signingPublicKey: String
    let encryptionPublicKey: String

    static var strengthAvailable: Strength {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) ? .biometry : .presence
    }

    static func accessControl(_ strength: Strength) throws -> SecAccessControl {
        // .biometryCurrentSet: enrolling another fingerprint invalidates the
        // keys. Someone who adds their finger to this Mac does not become an
        // approver; the cost is pairing again after changing fingerprints.
        let flags: SecAccessControlCreateFlags =
            strength == .biometry ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage, .userPresence]
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
        else { throw Problem.accessControl }
        return access
    }

    static func load() throws -> EnclaveKeys? {
        guard let signing = Keychain.read(signingAccount), let encryption = Keychain.read(encryptionAccount) else {
            return nil
        }
        // Reading the public halves needs no fingerprint.
        let signKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: signing.data)
        let encKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: encryption.data)
        return EnclaveKeys(
            signingBlob: signing.data, encryptionBlob: encryption.data, place: signing.place,
            signingPublicKey: B64U.encode(signKey.publicKey.x963Representation),
            encryptionPublicKey: B64U.encode(encKey.publicKey.x963Representation))
    }

    /// Makes the keys on first use. Never replaces existing ones: they may be
    /// the only thing that can open a vault.
    static func create() throws -> EnclaveKeys {
        guard SecureEnclave.isAvailable else { throw Problem.noSecureEnclave }
        if Keychain.read(signingAccount) != nil || Keychain.read(encryptionAccount) != nil { throw Problem.alreadyExist }
        let access = try accessControl(strengthAvailable)
        let signKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        let encKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        try Keychain.add(signingAccount, signKey.dataRepresentation)
        do {
            try Keychain.add(encryptionAccount, encKey.dataRepresentation)
        } catch {
            Keychain.delete(signingAccount)  // do not leave half an identity behind
            throw error
        }
        guard let keys = try load() else { throw Problem.missing }
        return keys
    }

    /// Hands back keys that will ask for a fingerprint when first used.
    ///
    /// `reason` is shown in the system's own prompt, which this app does not
    /// draw and cannot cover. It must name what is being approved, so that the
    /// prompt and the app's window can be compared at the moment of touching.
    func unlock(reason: String) throws -> Unlocked {
        let context = LAContext()
        context.localizedReason = reason
        // One context for both keys, so one touch covers opening the vault
        // keys and signing the answer.
        return Unlocked(
            signing: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: signingBlob, authenticationContext: context),
            encryption: try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: encryptionBlob, authenticationContext: context),
            context: context)
    }

    struct Unlocked: UnlockedKeys {
        let signing: SecureEnclave.P256.Signing.PrivateKey
        let encryption: SecureEnclave.P256.KeyAgreement.PrivateKey
        let context: LAContext

        func sign(_ message: Data) throws -> Data {
            do { return try signing.signature(for: message).rawRepresentation } catch { throw EnclaveKeys.translate(error) }
        }

        func agree(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
            do { return try encryption.sharedSecretFromKeyAgreement(with: peer) } catch { throw EnclaveKeys.translate(error) }
        }

        var encryptionPublicKey: Data { encryption.publicKey.x963Representation }

        /// Forget the authentication, so nothing more can be done with this touch.
        func lock() { context.invalidate() }
    }

    /// Tell "the person said no" apart from every other failure.
    static func translate(_ error: Error) -> Error {
        var current: NSError? = error as NSError
        while let nsError = current {
            let cancels: [LAError.Code] = [.userCancel, .appCancel, .systemCancel, .authenticationFailed]
            if nsError.domain == LAErrorDomain, cancels.contains(where: { $0.rawValue == nsError.code }) {
                return KeyUseCancelled()
            }
            current = nsError.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return error
    }
}
