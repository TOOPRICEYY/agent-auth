import Foundation

/// The computer this Mac is paired with, as learned at pairing time.
public struct Broker: Equatable, Sendable {
    public let id: String
    public let publicKey: String

    public init(id: String, publicKey: String) {
        self.id = id
        self.publicKey = publicKey
    }
}

/// A vault item's key, sealed to one approver's encryption key.
public struct WrappedKey: Equatable, Sendable {
    public let item: String
    public let deviceID: String
    public let box: SealedBox
}

/// A sign-in request, read out of the exact JSON the computer signed.
///
/// `raw` is kept because the decision must carry the hash of everything that
/// was signed, not of the fields this app happens to understand.
public struct ApprovalRequest: Equatable, Sendable {
    public let raw: JSON
    public let id: String
    public let brokerID: String
    public let expiresAt: Int64
    /// When the computer says it asked. For showing its age, nothing else.
    public let createdAt: Int64
    public let origin: String
    public let account: String
    public let methods: [String]
    public let agentClient: String
    public let agentSession: String
    /// Written by the agent. Unverified: shown, never acted on.
    public let reason: String
    public let maxTTL: Int64
    public let wantsOTP: Bool
    public let replyKey: String
    public let keys: [WrappedKey]
    /// Enclave mode only: a passkey ceremony for the approver holding the key.
    public let webauthn: CeremonyRequest?

    public struct Malformed: Error {}

    public init(raw: JSON) throws {
        guard
            let id = raw["id"]?.stringValue, let brokerID = raw["broker_id"]?.stringValue,
            let expiresAt = raw["expires_at"]?.intValue, let origin = raw["origin"]?.stringValue,
            let account = raw["account"]?.stringValue, let methods = raw["methods"]?.arrayValue,
            let agent = raw["agent"], let reason = raw["reason"]?.stringValue,
            let maxTTL = raw["max_ttl_s"]?.intValue, let wantsOTP = raw["wants_otp"]?.boolValue
        else { throw Malformed() }
        self.raw = raw
        self.id = id
        self.brokerID = brokerID
        self.expiresAt = expiresAt
        self.createdAt = raw["created_at"]?.intValue ?? Int64(Date().timeIntervalSince1970)
        self.origin = origin
        self.account = account
        self.methods = try methods.map { method in
            guard let name = method.stringValue else { throw Malformed() }
            return name
        }
        self.agentClient = agent["client"]?.stringValue ?? ""
        self.agentSession = agent["session"]?.stringValue ?? ""
        self.reason = reason
        self.maxTTL = maxTTL
        self.wantsOTP = wantsOTP
        self.replyKey = raw["reply_key"]?.stringValue ?? ""
        self.keys = try (raw["keys"]?.arrayValue ?? []).map { key in
            guard
                let item = key["item"]?.stringValue, let deviceID = key["device_id"]?.stringValue,
                let epk = key["epk"]?.stringValue, let ct = key["ct"]?.stringValue
            else { throw Malformed() }
            return WrappedKey(item: item, deviceID: deviceID, box: SealedBox(epk: epk, ct: ct))
        }
        self.webauthn = try raw["webauthn"].map { try CeremonyRequest(raw: $0) }
    }

    /// Whether this approver can hand over what the login needs.
    public enum KeyStanding: Equatable, Sendable {
        /// No stored secret is involved.
        case notNeeded
        case held
        /// The login needs stored secrets and none of them is sealed to this
        /// approver: the site does not accept it, or it was paired later and
        /// has not been given the vault keys. The computer would refuse its yes.
        case missing
    }

    public func keyStanding(deviceID: String) -> KeyStanding {
        let needed = Set(keys.map(\.item))
        if needed.isEmpty { return .notNeeded }
        return needed.isSubset(of: Set(keys.filter { $0.deviceID == deviceID }.map(\.item))) ? .held : .missing
    }

    public func hash() throws -> String {
        Signing.sha256B64U(try raw.canonicalData())
    }
}

/// What one envelope from the relay turned out to be.
public enum Classified: Equatable {
    case approval(ApprovalRequest)
    /// Expired, or not something a Mac acts on (a key transfer addressed to a
    /// phone, say). Nothing to show, nothing wrong.
    case ignore
    /// Failed verification. Counted, never displayed: showing it would let
    /// whoever forged it put words on the approval screen.
    case dropped
}

public enum Inbox {
    /// Decide what an envelope from the relay is. The relay is untrusted, so
    /// nothing from the envelope reaches the screen until the paired computer's
    /// signature over it has verified. Twin of `classify.ts` and `decide.ts`.
    public static func classify(envelope: JSON, broker: Broker, now: Int64) -> Classified {
        guard let request = envelope["request"], request.objectValue != nil,
            let signature = envelope["sig"]?.stringValue
        else { return .dropped }
        guard request["v"]?.intValue == 1 else { return .dropped }
        guard Signing.verify(publicKey: broker.publicKey, object: request, signature: signature) else { return .dropped }
        guard request["broker_id"]?.stringValue == broker.id else { return .dropped }
        if let expires = request["expires_at"]?.intValue, now >= expires { return .ignore }
        // Anything carrying a `kind` is another message type (a key transfer).
        // It is validly signed but is not a sign-in request, and this app does
        // not hand keys onward, so there is nothing for it to do.
        if request["kind"] != nil { return .ignore }
        guard let parsed = try? ApprovalRequest(raw: request) else { return .dropped }
        return .approval(parsed)
    }
}
