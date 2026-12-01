import CryptoKit
import Foundation

/// Enclave mode: the agent's passkey lives in this Mac's Secure Enclave and the
/// Mac signs each sign-in itself. Twin of `webauthn.py` and the phone app's
/// `passkeys/ceremony.ts`; protocol/testvectors pins all three to the same bytes.
///
/// The computer asking is not trusted with what gets signed. From the request
/// on screen alone this checks that the clientDataJSON names exactly the
/// origin shown, for this ceremony, and that the site id belongs to that
/// origin. It builds the authenticator data, which names the site the
/// signature is valid for, itself.
public struct CeremonyRequest: Equatable, Sendable {
    public let op: String  // "create" | "get"
    public let deviceID: String
    public let rpID: String
    public let clientDataJSON: String  // base64url
    public let credentialIDs: [String]
    public let userName: String

    init(raw: JSON) throws {
        guard
            let op = raw["op"]?.stringValue, op == "create" || op == "get",
            let deviceID = raw["device_id"]?.stringValue, let rpID = raw["rp_id"]?.stringValue,
            let clientData = raw["client_data_json"]?.stringValue, let ids = raw["credential_ids"]?.arrayValue,
            let userName = raw["user_name"]?.stringValue
        else { throw ApprovalRequest.Malformed() }
        self.op = op
        self.deviceID = deviceID
        self.rpID = rpID
        self.clientDataJSON = clientData
        self.credentialIDs = try ids.map { id in
            guard let text = id.stringValue else { throw ApprovalRequest.Malformed() }
            return text
        }
        self.userName = userName
    }
}

/// What this Mac remembers about a passkey it made. The key itself stays in the Enclave.
public struct HeldPasskey: Codable, Equatable, Sendable {
    public let credentialID: String
    public let rpID: String
    public let origin: String
    public let account: String
    public let userName: String
    public let brokerID: String
    public let createdAt: Int64

    public init(
        credentialID: String, rpID: String, origin: String, account: String, userName: String, brokerID: String,
        createdAt: Int64
    ) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.origin = origin
        self.account = account
        self.userName = userName
        self.brokerID = brokerID
        self.createdAt = createdAt
    }
}

public enum CeremonyProblem: String, Error, Sendable {
    case otherDevice = "other_device"
    case insecureOrigin = "insecure_origin"
    case rpIDMismatch = "rp_id_mismatch"
    case badClientData = "bad_client_data"
    case notHeld = "not_held"

    public var text: String {
        switch self {
        case .otherDevice: return "This passkey is held on another of your approvers. Approve there."
        case .insecureOrigin: return "The site is not using HTTPS, so its passkey cannot be used."
        case .rpIDMismatch: return "The passkey request names a different site from the one shown. Deny it."
        case .badClientData: return "The passkey request does not match the site shown. Deny it."
        case .notHeld: return "This Mac does not hold the passkey the site asked for."
        }
    }
}

public enum CeremonyPlan: Equatable, Sendable {
    case create(rpID: String, userName: String)
    case get(rpID: String, passkey: HeldPasskey, authenticatorData: Data, message: Data)
}

/// The Secure Enclave, as the ceremony needs it. Tests use software keys.
public protocol PasskeyKeys {
    /// Make a key for `credentialID`; return its public key as an uncompressed point.
    func createKey(credentialID: String) throws -> Data
    /// DER ECDSA signature over SHA-256 of `message` with that key.
    func sign(credentialID: String, message: Data) throws -> Data
}

public enum WebAuthn {
    static let up: UInt8 = 0x01
    static let uv: UInt8 = 0x04
    static let at: UInt8 = 0x40

    public static func rpIDMatches(_ rpID: String, origin: String) -> Bool {
        guard let host = URLComponents(string: origin)?.host?.lowercased(), !rpID.isEmpty else { return false }
        let id = rpID.lowercased()
        return host == id || host.hasSuffix("." + id)
    }

    static func secureOrigin(_ origin: String) -> Bool {
        if origin.hasPrefix("https://") { return true }
        return origin.range(of: #"^http://(localhost|127\.0\.0\.1)(:\d+)?$"#, options: .regularExpression) != nil
    }

    static func checkClientData(_ raw: Data, kind: String, origin: String) -> Bool {
        guard
            let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
            object["type"] as? String == kind, object["origin"] as? String == origin,
            let challenge = object["challenge"] as? String,
            challenge.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil,
            let decoded = try? B64U.decode(challenge), decoded.count >= 16
        else { return false }
        // JSONSerialization reads `true` as an NSNumber; anything but true is fine.
        if let cross = object["crossOrigin"] as? Bool, cross { return false }
        return true
    }

    /// rpIdHash (32) || flags (1) || signCount (4, always 0) || attested credential data.
    public static func authenticatorData(rpID: String, flags: UInt8, attested: Data = Data()) -> Data {
        var out = Data(SHA256.hash(data: Data(rpID.utf8)))
        out.append(flags)
        // 0, as Apple's own passkeys do: a key that cannot be copied has no clone to detect.
        out.append(contentsOf: [0, 0, 0, 0])
        out.append(attested)
        return out
    }

    /// {1: 2, 3: -7, -1: 1, -2: x, -3: y} in canonical CBOR.
    public static func coseES256(_ point: Data) throws -> Data {
        let bytes = [UInt8](point)
        guard bytes.count == 65, bytes[0] == 4 else { throw CeremonyProblem.badClientData }
        var out = Data([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
        out.append(contentsOf: bytes[1..<33])
        out.append(contentsOf: [0x22, 0x58, 0x20])
        out.append(contentsOf: bytes[33..<65])
        return out
    }

    /// AAGUID (zero: claims no particular model) || id length || id || COSE key.
    public static func attestedCredential(credentialID: Data, point: Data) throws -> Data {
        var out = Data(count: 16)
        out.append(UInt8(credentialID.count >> 8))
        out.append(UInt8(credentialID.count & 0xFF))
        out.append(credentialID)
        out.append(try coseES256(point))
        return out
    }

    public static func assertionMessage(authenticatorData: Data, clientData: Data) -> Data {
        authenticatorData + Data(SHA256.hash(data: clientData))
    }

    /// Whether this Mac may perform the ceremony in `request`, and what exactly it would sign.
    public static func plan(_ request: ApprovalRequest, deviceID: String, held: [HeldPasskey]) throws -> CeremonyPlan {
        guard let ceremony = request.webauthn else { throw ApprovalRequest.Malformed() }
        if ceremony.deviceID != deviceID { throw CeremonyProblem.otherDevice }
        if !secureOrigin(request.origin) { throw CeremonyProblem.insecureOrigin }
        if !rpIDMatches(ceremony.rpID, origin: request.origin) { throw CeremonyProblem.rpIDMismatch }
        guard let clientData = try? B64U.decode(ceremony.clientDataJSON),
            checkClientData(clientData, kind: "webauthn." + ceremony.op, origin: request.origin)
        else { throw CeremonyProblem.badClientData }
        if ceremony.op == "create" { return .create(rpID: ceremony.rpID, userName: ceremony.userName) }
        guard
            let passkey = held.first(where: { ceremony.credentialIDs.contains($0.credentialID) && $0.rpID == ceremony.rpID })
        else { throw CeremonyProblem.notHeld }
        let auth = authenticatorData(rpID: ceremony.rpID, flags: up | uv)
        return .get(
            rpID: ceremony.rpID, passkey: passkey, authenticatorData: auth,
            message: assertionMessage(authenticatorData: auth, clientData: clientData))
    }

    /// Carry out the plan with the Enclave. Returns the result for the decision
    /// and, for a new key, what to remember about it.
    public static func perform(
        _ plan: CeremonyPlan, request: ApprovalRequest, brokerID: String, keys: PasskeyKeys, now: Int64,
        newCredentialID: Data
    ) throws -> (result: JSON, created: HeldPasskey?) {
        switch plan {
        case .get(_, let passkey, let auth, let message):
            let signature = try keys.sign(credentialID: passkey.credentialID, message: message)
            return (
                .object([
                    "credential_id": .string(passkey.credentialID), "authenticator_data": .string(B64U.encode(auth)),
                    "signature": .string(B64U.encode(signature)), "public_key": .string(""),
                ]), nil
            )
        case .create(let rpID, let userName):
            let id = B64U.encode(newCredentialID)
            let point = try keys.createKey(credentialID: id)
            let auth = authenticatorData(
                rpID: rpID, flags: up | uv | at, attested: try attestedCredential(credentialID: newCredentialID, point: point))
            let held = HeldPasskey(
                credentialID: id, rpID: rpID, origin: request.origin, account: request.account, userName: userName,
                brokerID: brokerID, createdAt: now)
            return (
                .object([
                    "credential_id": .string(id), "authenticator_data": .string(B64U.encode(auth)),
                    "signature": .string(""), "public_key": .string(B64U.encode(point)),
                ]), held
            )
        }
    }
}
