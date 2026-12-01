import CryptoKit
import Foundation

/// Sealed boxes: encrypt to a P-256 public key. Twin of `sealed.py`, which
/// explains the construction and why the context matters.
///
///     shared = ECDH(ephemeral, recipient)          the x coordinate, 32 bytes
///     key    = HKDF-SHA256(shared, salt: epk || recipient, info: info, 32 bytes)
///     ct     = nonce(12) || AES-256-GCM(key, nonce, plaintext, aad: info)
public struct SealedBox: Equatable, Sendable {
    public let epk: String
    public let ct: String

    public init(epk: String, ct: String) {
        self.epk = epk
        self.ct = ct
    }
}

public enum Sealed {
    /// One error for every way a box can fail to open, so a caller (or anyone
    /// watching) cannot tell a wrong key from a wrong context from tampering.
    public struct OpenError: Error {}

    private static func point(_ data: Data) throws -> P256.KeyAgreement.PublicKey {
        guard data.count == 65, data.first == 0x04 else { throw OpenError() }
        return try P256.KeyAgreement.PublicKey(x963Representation: data)  // rejects points off the curve
    }

    private static func derive(_ shared: SharedSecret, epk: Data, recipient: Data, info: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: epk + recipient, sharedInfo: info, outputByteCount: 32)
    }

    public static func seal(to recipientPublicKey: String, plaintext: Data, info: Data) throws -> SealedBox {
        let recipient = try B64U.decode(recipientPublicKey)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let epk = ephemeral.publicKey.x963Representation
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: try point(recipient))
        let key = derive(shared, epk: epk, recipient: recipient, info: info)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(), authenticating: info)
        // `combined` is nonce || ciphertext || tag, which is the wire format.
        guard let combined = box.combined else { throw OpenError() }
        return SealedBox(epk: B64U.encode(epk), ct: B64U.encode(combined))
    }

    public static func open(_ box: SealedBox, info: Data, keys: UnlockedKeys) throws -> Data {
        do {
            let epk = try B64U.decode(box.epk)
            let combined = try B64U.decode(box.ct)
            guard combined.count >= 12 + 16 else { throw OpenError() }
            let shared = try keys.agree(with: try point(epk))
            let key = derive(shared, epk: epk, recipient: keys.encryptionPublicKey, info: info)
            return try AES.GCM.open(try AES.GCM.SealedBox(combined: combined), using: key, authenticating: info)
        } catch let error as KeyUseCancelled {
            throw error  // the person cancelled Touch ID; that is not a bad box
        } catch {
            throw OpenError()
        }
    }

    // Contexts. Canonical JSON, so every implementation builds identical bytes.

    public static func vaultKeyInfo(origin: String, account: String, item: String) throws -> Data {
        try JSON.object([
            "purpose": .string("agent-auth/vault-key/v1"), "origin": .string(origin),
            "account": .string(account), "item": .string(item),
        ]).canonicalData()
    }

    public static func replyKeyInfo(requestID: String, item: String) throws -> Data {
        try JSON.object([
            "purpose": .string("agent-auth/reply-key/v1"), "request_id": .string(requestID), "item": .string(item),
        ]).canonicalData()
    }

    public static func otpInfo(requestID: String) throws -> Data {
        try JSON.object(["purpose": .string("agent-auth/otp/v1"), "request_id": .string(requestID)]).canonicalData()
    }
}

/// Thrown by a key implementation when the person dismisses the system prompt.
public struct KeyUseCancelled: Error {
    public init() {}
}
