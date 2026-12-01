import CryptoKit
import Foundation

/// What `agent-auth pair` prints. Twin of `pairing.py` and `offer.ts`.
public struct PairingOffer: Equatable {
    public let relay: String
    public let mailbox: String
    public let deviceToken: String
    public let brokerID: String
    public let brokerPublicKey: String
    /// Proves this app was given the link by someone at the computer. Never sent anywhere.
    public let secret: String
    /// Which computer the broker runs on; compared with this Mac's own id.
    public let brokerMachine: String

    public enum Problem: Error, Equatable {
        case notAPairingLink
        case unreadable
        case olderBroker
        case newerBroker
        case incomplete
        case badRelay
    }

    /// Version 2: the proof covers the approver's kind and machine id.
    static let version: Int64 = 2
    static let prefix = "agentauth://pair#"

    public init(link: String) throws {
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(PairingOffer.prefix) else { throw Problem.notAPairingLink }
        guard let data = try? B64U.decode(String(trimmed.dropFirst(PairingOffer.prefix.count))),
            let body = try? JSON.parse(data)
        else { throw Problem.unreadable }
        guard let version = body["v"]?.intValue else { throw Problem.unreadable }
        if version < PairingOffer.version { throw Problem.olderBroker }
        if version > PairingOffer.version { throw Problem.newerBroker }
        func field(_ name: String) throws -> String {
            guard let value = body[name]?.stringValue, !value.isEmpty else { throw Problem.incomplete }
            return value
        }
        relay = try field("relay")
        mailbox = try field("mailbox")
        deviceToken = try field("device_token")
        brokerID = try field("broker_id")
        brokerPublicKey = try field("broker_pub")
        secret = try field("secret")
        brokerMachine = body["broker_machine"]?.stringValue ?? ""
        guard let url = URL(string: relay), let scheme = url.scheme?.lowercased(),
            scheme == "https" || scheme == "http", url.host != nil
        else { throw Problem.badRelay }
    }
}

/// What the computer records about this approver. Every field is covered by the proof.
public struct PairingDevice: Equatable, Sendable {
    public let deviceID: String
    public let name: String
    public let publicKey: String
    public let encPublicKey: String
    public let kind: String
    public let machineID: String

    public init(deviceID: String, name: String, publicKey: String, encPublicKey: String, kind: String = "mac", machineID: String) {
        self.deviceID = deviceID
        self.name = name
        self.publicKey = publicKey
        self.encPublicKey = encPublicKey
        self.kind = kind
        self.machineID = machineID
    }

    var fields: [String: JSON] {
        [
            "device_id": .string(deviceID), "name": .string(name), "public_key": .string(publicKey),
            "enc_public_key": .string(encPublicKey), "kind": .string(kind), "machine_id": .string(machineID),
        ]
    }

    /// HMAC-SHA256 over the canonical device record, keyed with the pairing
    /// secret. The relay, which carries the message, never sees the secret, so
    /// it cannot swap in keys of its own.
    public func proof(secret: String) throws -> String {
        let key = SymmetricKey(data: try B64U.decode(secret))
        let mac = HMAC<SHA256>.authenticationCode(for: try JSON.object(fields).canonicalData(), using: key)
        return B64U.encode(Data(mac))
    }

    /// The body posted to the relay's pairing endpoint.
    public func message(secret: String) throws -> JSON {
        var body = fields
        body["proof"] = .string(try proof(secret: secret))
        return .object(body)
    }

    /// The code a phone scans to learn this Mac's keys directly, for the key
    /// transfer in `transfer.py`. Twin of `deviceCardUri` in `transfer.ts`.
    ///
    /// The scan is also what makes this Mac an approver: the phone signs what
    /// it read here, including `kind` and `machine_id`, and the computer
    /// counts this Mac only while that signature fits its own record. So a
    /// computer cannot pass this Mac off as a phone, or as a different machine.
    public func cardURI() throws -> String {
        var body = fields
        body["v"] = .int(1)
        let card = JSON.object(body)
        return "agentauth://device#" + B64U.encode(try card.canonicalData())
    }
}

/// A stable id for this computer. Twin of `machine.py`: equal results on the
/// broker and in this app mean they share a machine.
public enum Machine {
    public static func fingerprint(ofPlatformUUID raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty { return "" }
        let digest = SHA256.hash(data: Data("agent-auth/machine-id/v1\0".utf8) + Data(trimmed.utf8))
        return String(digest.map { String(format: "%02x", $0) }.joined().prefix(32))
    }
}

/// The rule the owner chose: by default an approver must be a separate device
/// from the computer the agent runs on.
///
/// The broker enforces this too, but the broker on a compromised Mac is the
/// one party that cannot be trusted to, so the app decides for itself.
public enum SameMachine {
    public enum Standing: Equatable {
        /// The request comes from another computer.
        case separate
        /// From this Mac, for a site the owner has allowed here.
        case allowed
        /// From this Mac, for a site not allowed here. No Approve button.
        case blocked
    }

    public static func standing(brokerMachine: String, thisMachine: String, origin: String, allowed: Set<String>) -> Standing {
        // An unknown id on either side cannot show the two are separate. An
        // honest broker on another computer always sends its id, so treating
        // "unknown" as "same" only ever costs an opt-in, never a wrong approval.
        if !brokerMachine.isEmpty, !thisMachine.isEmpty, brokerMachine != thisMachine { return .separate }
        return allowed.contains(origin) ? .allowed : .blocked
    }
}
