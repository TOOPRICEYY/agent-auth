import ApproverCore
import Foundation
import Security

/// One computer this Mac approves for.
struct Pairing: Equatable, Identifiable {
    let relay: String
    let mailbox: String
    let deviceToken: String
    let brokerID: String
    let brokerPublicKey: String
    /// The broker's machine id from the pairing link; compared with ours.
    let brokerMachine: String
    let pairedAt: Int64

    var id: String { brokerID + "/" + mailbox }
    var broker: Broker { Broker(id: brokerID, publicKey: brokerPublicKey) }
    var isThisMac: Bool { brokerMachine.isEmpty || Platform.machineID.isEmpty || brokerMachine == Platform.machineID }

    /// Which way this app reaches the computer's admin API.
    var route: AdminRoute { AdminRoute.choose(brokerMachine: brokerMachine, thisMachine: Platform.machineID) }

    var json: JSON {
        .object([
            "relay": .string(relay), "mailbox": .string(mailbox), "device_token": .string(deviceToken),
            "broker_id": .string(brokerID), "broker_pub": .string(brokerPublicKey),
            "broker_machine": .string(brokerMachine), "paired_at": .int(pairedAt),
        ])
    }

    init(offer: PairingOffer, now: Int64) {
        relay = offer.relay
        mailbox = offer.mailbox
        deviceToken = offer.deviceToken
        brokerID = offer.brokerID
        brokerPublicKey = offer.brokerPublicKey
        brokerMachine = offer.brokerMachine
        pairedAt = now
    }

    init?(json: JSON) {
        guard
            let relay = json["relay"]?.stringValue, let mailbox = json["mailbox"]?.stringValue,
            let deviceToken = json["device_token"]?.stringValue, let brokerID = json["broker_id"]?.stringValue,
            let brokerPublicKey = json["broker_pub"]?.stringValue, let brokerMachine = json["broker_machine"]?.stringValue,
            let pairedAt = json["paired_at"]?.intValue
        else { return nil }
        self.relay = relay
        self.mailbox = mailbox
        self.deviceToken = deviceToken
        self.brokerID = brokerID
        self.brokerPublicKey = brokerPublicKey
        self.brokerMachine = brokerMachine
        self.pairedAt = pairedAt
    }
}

/// What this app remembers: who it is paired with, and which sites may be
/// approved for an agent on this same Mac.
///
/// The file is signed with the Enclave signing key, and checked on every load.
/// Both lists decide what gets approved: a swapped broker key would let
/// another program put its own requests on the approval screen, and an edited
/// allow-list would switch off the separate-device rule. Signing means neither
/// can be changed without a fingerprint, even by a program running as you.
struct ApproverSettings: Equatable {
    var pairings: [Pairing] = []
    /// Origins the owner has allowed to be approved from the agent's own Mac.
    var allowedHere: Set<String> = []
    /// Goes up with every save, so the app can notice an older file put back.
    var revision: Int64 = 0

    var json: JSON {
        .object([
            "v": .int(1),
            "revision": .int(revision),
            "pairings": .array(pairings.map(\.json)),
            "allowed_here": .array(allowedHere.sorted().map { .string($0) }),
        ])
    }

    init() {}

    init?(json: JSON) {
        guard json["v"]?.intValue == 1, let revision = json["revision"]?.intValue,
            let pairings = json["pairings"]?.arrayValue, let allowed = json["allowed_here"]?.arrayValue
        else { return nil }
        self.revision = revision
        self.pairings = pairings.compactMap(Pairing.init(json:))
        self.allowedHere = Set(allowed.compactMap(\.stringValue))
        if self.pairings.count != pairings.count || self.allowedHere.count != allowed.count { return nil }
    }
}

enum SettingsStore {
    enum Loaded {
        case fresh
        case ok(ApproverSettings)
        /// The file exists but its signature does not verify, or it is older
        /// than one this app has already seen. The app refuses to use it.
        case tampered
    }

    static var file: URL { Platform.supportDirectory.appendingPathComponent("settings.json") }
    private static let revisionAccount = "settings-revision"

    static func load(signingPublicKey: String) -> Loaded {
        guard let data = try? Data(contentsOf: file) else {
            // No file is only "fresh" if we never saved one.
            return Keychain.read(revisionAccount) == nil ? .fresh : .tampered
        }
        guard let body = try? JSON.parse(data), let inner = body["settings"], let sig = body["sig"]?.stringValue,
            Signing.verify(publicKey: signingPublicKey, object: inner, signature: sig),
            let settings = ApproverSettings(json: inner)
        else { return .tampered }
        if let seen = Keychain.read(revisionAccount), let text = String(data: seen.data, encoding: .utf8),
            let highest = Int64(text), settings.revision < highest
        {
            return .tampered
        }
        return .ok(settings)
    }

    /// Signs the settings. Signing uses the Enclave key, so this is the step
    /// that asks for a fingerprint; nothing is written yet.
    static func sign(_ settings: ApproverSettings, keys: UnlockedKeys) throws -> Data {
        let inner = settings.json
        let sig = try keys.sign(try inner.canonicalData())
        return try JSON.object(["settings": inner, "sig": .string(B64U.encode(sig))]).canonicalData()
    }

    /// Writes settings already signed by `sign`.
    static func write(_ signed: Data, revision: Int64) throws {
        try FileManager.default.createDirectory(
            at: Platform.supportDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try signed.write(to: file, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        // Remember the newest revision outside the file. Best effort: it
        // raises the bar for putting an old file back, it is not a guarantee.
        Keychain.delete(revisionAccount)
        _ = try? Keychain.add(revisionAccount, Data(String(revision).utf8))
    }
}

/// This Mac's name and id as an approver. Not secret; kept beside the keys.
struct Identity: Equatable {
    let deviceID: String
    let name: String

    private static let account = "identity"

    static func load() -> Identity? {
        guard let stored = Keychain.read(account), let json = try? JSON.parse(stored.data),
            let deviceID = json["device_id"]?.stringValue, let name = json["name"]?.stringValue
        else { return nil }
        return Identity(deviceID: deviceID, name: name)
    }

    static func create() throws -> Identity {
        var bytes = [UInt8](repeating: 0, count: 8)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw Keychain.Failure(status: errSecAllocate)
        }
        let identity = Identity(
            deviceID: "dev_" + bytes.map { String(format: "%02x", $0) }.joined(), name: Platform.computerName)
        let json = JSON.object(["device_id": .string(identity.deviceID), "name": .string(identity.name)])
        try Keychain.add(account, try json.canonicalData())
        return identity
    }
}
