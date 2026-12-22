import CryptoKit
import Foundation

/// The approver apps' admin calls (protocol/ADMIN.md): how this Mac sees and
/// changes its broker. Twin of `src/agent_auth/admin_api/models.py` and `core.py`.
///
///     SignedAdminCall   { call: { v, kind: "admin_call", id, broker_id, device_id, session?,
///                                 issued_at, expires_at, reply_key, payload? | op, args }, sig }
///     SignedAdminResult { result: { v, kind: "admin_result", call_id, broker_id, issued_at, box }, sig }
///
/// What makes it safe to drive from an app that runs as the same user as the
/// agent:
///
///   * A change is signed with this Mac's Secure Enclave key, which signs only
///     after Touch ID. The agent can ask for a fingerprint but cannot supply one.
///   * The op and its arguments are sealed to the broker's transport key, and
///     a secret going in (a password being added) is sealed again to that key
///     for this call and field only.
///   * The answer is believed only if the broker key pinned at pairing signed
///     it, it names this call, and it opens with this call's one-time reply
///     key. So a program squatting on the broker's port, or the relay, can
///     neither read what was sent nor forge what comes back.
public enum Admin {
    public static let version: Int64 = 1
    /// How long a call is good for. The broker accepts at most 300 s.
    public static let lifetime: Int64 = 120

    public enum Problem: Error, Equatable {
        /// The answer was not signed by the pinned broker key, or is not for this call.
        case notFromBroker
        /// The answer did not open with this call's reply key, or is malformed.
        case unreadable
        /// The broker refused the call. `code` is stable; `message` is for people.
        case refused(code: String, message: String)
        /// A secret or argument this app will not send.
        case badInput(String)
    }

    // MARK: Contexts. Canonical JSON, identical to sealed.py.

    public static func callInfo(_ callID: String) throws -> Data {
        try JSON.object(["purpose": .string("agent-auth/admin-call/v1"), "call_id": .string(callID)]).canonicalData()
    }

    public static func resultInfo(_ callID: String) throws -> Data {
        try JSON.object(["purpose": .string("agent-auth/admin-result/v1"), "call_id": .string(callID)]).canonicalData()
    }

    public static func secretInfo(_ callID: String, field: String) throws -> Data {
        try JSON.object([
            "purpose": .string("agent-auth/admin-secret/v1"), "call_id": .string(callID), "field": .string(field),
        ]).canonicalData()
    }

    /// 16 random bytes, base64url: 22 characters, safe in a URL path.
    public static func newCallID() -> String {
        B64U.encode(SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) })
    }

    // MARK: Building a call

    /// A call ready to send, and what is needed to read its answer.
    public struct Prepared: @unchecked Sendable {
        public let id: String
        public let envelope: JSON
        let replyKey: P256.KeyAgreement.PrivateKey
    }

    /// Who signs. `sign` returns raw r || s over SHA-256 of the message.
    public struct Signer {
        public let sign: (Data) throws -> Data
        /// The read session id when signing with a session key; nil for the device key.
        public let session: String?
        /// The reply key: fresh per call for the device key; the session key for reads.
        public let replyKey: P256.KeyAgreement.PrivateKey

        public init(session: String?, replyKey: P256.KeyAgreement.PrivateKey, sign: @escaping (Data) throws -> Data) {
            self.session = session
            self.replyKey = replyKey
            self.sign = sign
        }

        /// The device key (Secure Enclave, Touch ID): for every change, and to open a read session.
        public static func device(_ keys: UnlockedKeys) -> Signer {
            Signer(session: nil, replyKey: P256.KeyAgreement.PrivateKey(), sign: { try keys.sign($0) })
        }
    }

    /// An ephemeral key a read session delegates to. Lives in this app's memory
    /// only; the broker accepts it for read ops, for at most 15 minutes.
    public struct ReadSession: @unchecked Sendable {
        public let id: String
        public let expiresAt: Int64
        public let transportKey: String
        /// nil from a computer too old to say.
        public let isOwner: Bool?
        public let computer: String?
        let key: P256.Signing.PrivateKey

        public var signer: Signer {
            // One P-256 key, as the broker expects: it verifies reads with it and seals answers to it.
            let agreement = try! P256.KeyAgreement.PrivateKey(rawRepresentation: key.rawRepresentation)
            return Signer(session: id, replyKey: agreement, sign: { [key] in try key.signature(for: $0).rawRepresentation })
        }

        public func isUsable(now: Int64) -> Bool { now < expiresAt - 30 }
    }

    /// The key a new read session will be signed with, before the broker has agreed to it.
    public static func newReadKey() -> P256.Signing.PrivateKey { P256.Signing.PrivateKey() }

    /// Builds and signs a call.
    ///
    /// - `transportKey`: nil only for `session.open`, whose op travels in the
    ///   clear because its answer is what delivers the transport key.
    /// - `secrets`: each is sealed to the transport key for this call and its
    ///   field name, and put into `args` under that name.
    public static func prepare(
        op: String, args: [String: JSON] = [:], secrets: [String: Data] = [:], brokerID: String, deviceID: String,
        transportKey: String?, signer: Signer, now: Int64, id: String = Admin.newCallID()
    ) throws -> Prepared {
        var args = args
        var call: [String: JSON] = [
            "v": .int(version),
            "kind": .string("admin_call"),
            "id": .string(id),
            "broker_id": .string(brokerID),
            "device_id": .string(deviceID),
            "issued_at": .int(now),
            "expires_at": .int(now + lifetime),
            "reply_key": .string(B64U.encode(signer.replyKey.publicKey.x963Representation)),
        ]
        if let session = signer.session { call["session"] = .string(session) }
        if let transportKey {
            for (field, plain) in secrets {
                let box = try Sealed.seal(to: transportKey, plaintext: plain, info: try secretInfo(id, field: field))
                args[field] = .object(["epk": .string(box.epk), "ct": .string(box.ct)])
            }
            let payload = try JSON.object(["op": .string(op), "args": .object(args)]).canonicalData()
            let box = try Sealed.seal(to: transportKey, plaintext: payload, info: try callInfo(id))
            call["payload"] = .object(["epk": .string(box.epk), "ct": .string(box.ct)])
        } else {
            guard op == "session.open", secrets.isEmpty else { throw Problem.badInput("only session.open is sent in the clear") }
            call["op"] = .string(op)
            call["args"] = .object(args)
        }
        let body = JSON.object(call)
        let sig = try signer.sign(try body.canonicalData())
        return Prepared(id: id, envelope: .object(["call": body, "sig": .string(B64U.encode(sig))]), replyKey: signer.replyKey)
    }

    // MARK: Reading the answer

    /// Checks and opens an answer. Returns `data` on success; throws `.refused` for the broker's no.
    public static func open(_ answer: JSON, for call: Prepared, brokerID: String, brokerPublicKey: String) throws -> JSON {
        guard let result = answer["result"], let sig = answer["sig"]?.stringValue,
            Signing.verify(publicKey: brokerPublicKey, object: result, signature: sig)
        else { throw Problem.notFromBroker }
        guard result["kind"]?.stringValue == "admin_result", result["v"]?.intValue == version,
            result["call_id"]?.stringValue == call.id, result["broker_id"]?.stringValue == brokerID
        else { throw Problem.notFromBroker }
        guard let epk = result["box"]?["epk"]?.stringValue, let ct = result["box"]?["ct"]?.stringValue else {
            throw Problem.unreadable
        }
        let body: JSON
        do {
            let keys = SoftwareKeys(encryption: call.replyKey)
            let plain = try Sealed.open(SealedBox(epk: epk, ct: ct), info: try resultInfo(call.id), keys: keys)
            body = try JSON.parse(plain)
        } catch {
            throw Problem.unreadable
        }
        if body["ok"]?.boolValue == true { return body["data"] ?? .object([:]) }
        throw Problem.refused(
            code: body["error"]?["code"]?.stringValue ?? "refused",
            message: body["error"]?["message"]?.stringValue ?? "The broker refused this.")
    }

    /// Reads a `session.open` answer into a session this app can sign reads with.
    public static func session(from data: JSON, key: P256.Signing.PrivateKey) throws -> ReadSession {
        guard let id = data["session"]?.stringValue, let expires = data["expires_at"]?.intValue,
            let transport = data["transport_key"]?.stringValue, (try? B64U.decode(transport))?.count == 65
        else { throw Problem.unreadable }
        return ReadSession(
            id: id, expiresAt: expires, transportKey: transport, isOwner: data["you_are_owner"]?.boolValue,
            computer: data["computer"]?.stringValue, key: key)
    }
}

// MARK: Transports

/// Carries an envelope to the broker and brings back its answer. Neither is trusted.
public protocol AdminTransport: Sendable {
    func send(_ envelope: JSON, callID: String) async throws -> JSON
}

public struct AdminTransportFailure: Error, Equatable {
    public let status: Int
    public let detail: String
    /// The call may have reached the computer although no answer came back, so
    /// "it was not done" would be a guess.
    public let mayHaveRun: Bool

    public init(status: Int, detail: String, mayHaveRun: Bool = false) {
        self.status = status
        self.detail = detail
        self.mayHaveRun = mayHaveRun
    }
}

/// The broker on this Mac, at its loopback address. Used when the pairing is with this same Mac.
public struct LocalAdminTransport: AdminTransport {
    let url: URL
    /// One for the app's life: a URLSession made per call is never given back.
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 90  // pairing and imports do real work
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.connectionProxyDictionary = [:]  // never through a proxy: this is loopback
        return URLSession(configuration: config)
    }()

    public init(port: Int = 19876) {
        url = URL(string: "http://127.0.0.1:\(port)/admin/call")!
    }

    public func send(_ envelope: JSON, callID: String) async throws -> JSON {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try envelope.canonicalData()
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await Self.session.data(for: request)
        } catch let error as URLError where [.timedOut, .networkConnectionLost].contains(error.code) {
            throw AdminTransportFailure(status: 0, detail: "agent-auth on this Mac did not answer", mayHaveRun: true)
        } catch {
            throw AdminTransportFailure(status: 0, detail: "agent-auth is not running on this Mac")
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            let said = (try? JSON.parse(data))?["detail"]?.stringValue ?? ""
            throw AdminTransportFailure(status: status, detail: said)
        }
        return try JSON.parse(data)
    }
}

/// A broker elsewhere, through the relay mailbox both are paired on.
public struct RelayAdminTransport: AdminTransport {
    let relay: RelayClient
    let waitSeconds: Int

    public init(relay: RelayClient, waitSeconds: Int = 60) {
        self.relay = relay
        self.waitSeconds = waitSeconds
    }

    public func send(_ envelope: JSON, callID: String) async throws -> JSON {
        try await relay.adminCall(envelope, callID: callID, waitSeconds: waitSeconds)
    }
}
