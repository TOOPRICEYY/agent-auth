import CryptoKit
import Foundation

/// ECDSA P-256 with SHA-256 over canonical JSON. Twin of `signing.py` and `p256.ts`.
/// Signatures are raw r || s (64 bytes); public keys are uncompressed points (65 bytes).
public enum Signing {
    public static func verify(publicKey: String, object: JSON, signature: String) -> Bool {
        guard
            let point = try? B64U.decode(publicKey), point.count == 65,
            let key = try? P256.Signing.PublicKey(x963Representation: point),
            let raw = try? B64U.decode(signature), raw.count == 64,
            let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: raw),
            let message = try? object.canonicalData()
        else { return false }
        // Hashes the message with SHA-256 itself.
        return key.isValidSignature(parsed, for: message)
    }

    public static func sha256B64U(_ data: Data) -> String {
        B64U.encode(Data(SHA256.hash(data: data)))
    }
}

/// The two device keys while they are usable. In the app these are backed by
/// the Secure Enclave, so "usable" means "Touch ID has just succeeded" and the
/// private keys themselves never exist in the app's memory. Tests use software keys.
public protocol UnlockedKeys {
    /// Raw r || s signature over SHA-256 of `message`.
    func sign(_ message: Data) throws -> Data
    /// ECDH with the encryption key.
    func agree(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret
    /// This device's encryption public key, uncompressed.
    var encryptionPublicKey: Data { get }
}

public struct SoftwareKeys: UnlockedKeys {
    public let signing: P256.Signing.PrivateKey
    public let encryption: P256.KeyAgreement.PrivateKey

    public init(signing: P256.Signing.PrivateKey = .init(), encryption: P256.KeyAgreement.PrivateKey = .init()) {
        self.signing = signing
        self.encryption = encryption
    }

    public func sign(_ message: Data) throws -> Data {
        try signing.signature(for: message).rawRepresentation
    }

    public func agree(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try encryption.sharedSecretFromKeyAgreement(with: peer)
    }

    public var encryptionPublicKey: Data { encryption.publicKey.x963Representation }
}
