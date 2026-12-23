import CryptoKit
import Foundation

/// Something that can ask the person for a fingerprint and hand over the keys for one piece of work.
/// In the app this is the Secure Enclave behind Touch ID; tests use software keys.
public protocol KeyUnlocking: Sendable {
    /// `reason` is shown in the system's own prompt. The keys are good for `work` and nothing after it.
    func withUnlockedKeys<T: Sendable>(reason: String, _ work: @escaping @Sendable (UnlockedKeys) async throws -> T)
        async throws -> T
}

/// What the computer says this device is to it.
public enum Standing: Equatable, Sendable {
    /// The approver that may also loosen rules and add or remove others.
    case owner
    /// Counts as an approver.
    case approver
    /// Paired, but no approver has signed for it yet, so its answers are not accepted.
    case waiting
    /// The computer does not know this device.
    case unknown
    /// No usable answer. The text says why.
    case unanswered(String)
}

/// One paired computer's admin API: reads under a read session, changes under the device key.
///
/// Holds the read session (at most 15 minutes, in memory only) and what the
/// computer has said about this device, so that a screen full of reads asks
/// for one fingerprint and not one each.
public actor AdminClient {
    public struct Target: Equatable, Sendable {
        public let brokerID: String
        public let brokerPublicKey: String
        public let deviceID: String

        public init(brokerID: String, brokerPublicKey: String, deviceID: String) {
            self.brokerID = brokerID
            self.brokerPublicKey = brokerPublicKey
            self.deviceID = deviceID
        }
    }

    public static let readReason = "show agent-auth's settings on this Mac for 15 minutes"

    private let target: Target
    private let transport: AdminTransport
    private let unlocking: KeyUnlocking
    private var session: Admin.ReadSession?
    private var transportKey: String?
    private var opening: Task<Admin.ReadSession, Error>?

    /// Whether this device is the owner, as the computer last said. nil: it has not said (an older one never does).
    public private(set) var isOwner: Bool?
    /// The computer's own name, for display.
    public private(set) var computer: String?

    public init(target: Target, transport: AdminTransport, unlocking: KeyUnlocking) {
        self.target = target
        self.transport = transport
        self.unlocking = unlocking
    }

    private static var now: Int64 { Int64(Date().timeIntervalSince1970) }

    /// The broker answers these when it has restarted (sessions live in its memory) or has a new transport key.
    private static let stale: Set<String> = ["session_expired", "bad_payload"]

    // MARK: Calls

    /// A read, signed by the read session (opening one first, with Touch ID, if needed).
    public func read(_ op: String, _ args: [String: JSON] = [:]) async throws -> JSON {
        for attempt in 0..<2 {
            let session = try await usableSession()
            let call = try Admin.prepare(
                op: op, args: args, brokerID: target.brokerID, deviceID: target.deviceID,
                transportKey: session.transportKey, signer: session.signer, now: Self.now)
            do {
                let answer = try await Self.exchange(call, target: target, transport: transport)
                if let owner = answer["you_are_owner"]?.boolValue { isOwner = owner }
                return answer
            } catch Admin.Problem.refused(let code, _) where attempt == 0 && Self.stale.contains(code) {
                // Another read may have noticed first and already opened a new one: keep that.
                if self.session?.id == session.id {
                    self.session = nil
                    transportKey = nil
                }
            }
        }
        throw Admin.Problem.unreadable
    }

    /// A change: signed by the device key on this very call, after Touch ID.
    /// `reason` is shown in the system's fingerprint prompt and must name the change.
    @discardableResult
    public func write(_ op: String, _ args: [String: JSON] = [:], secrets: [String: Data] = [:], reason: String) async throws
        -> JSON
    {
        let (target, transport, known) = (self.target, self.transport, transportKey)
        do {
            let (data, opened) = try await unlocking.withUnlockedKeys(reason: reason) { keys -> (JSON, Admin.ReadSession?) in
                var opened: Admin.ReadSession?
                var transportKey = known
                for attempt in 0..<2 {
                    if transportKey == nil {
                        // Learn the transport key with the same touch, from an answer the pinned broker key signed.
                        let session = try await Self.open(with: keys, target: target, transport: transport)
                        opened = session
                        transportKey = session.transportKey
                    }
                    let call = try Admin.prepare(
                        op: op, args: args, secrets: secrets, brokerID: target.brokerID, deviceID: target.deviceID,
                        transportKey: transportKey, signer: .device(keys), now: Self.now)
                    do {
                        return (try await Self.exchange(call, target: target, transport: transport, changes: true), opened)
                    } catch Admin.Problem.refused(code: "bad_payload", _) where attempt == 0 && known != nil {
                        // The computer has a new transport key. It could not read the call, so it did nothing.
                        transportKey = nil
                    }
                }
                throw Admin.Problem.unreadable
            }
            if let opened { adopt(opened) }
            return data
        } catch Admin.Problem.refused(let code, let message) {
            // The owner changed since this app last asked.
            if code == "owner_only" { isOwner = false }
            throw Admin.Problem.refused(code: code, message: message)
        }
    }

    /// Asks the computer what this device is to it, with keys already unlocked for something else.
    ///
    /// `patience`: how long to keep asking while the answer is "not paired".
    /// Right after pairing, the computer needs a moment to record this device.
    /// `by`: a transport to use for this instead of the usual one.
    public func standing(with keys: UnlockedKeys, patience: TimeInterval = 0, by other: AdminTransport? = nil) async -> Standing {
        let deadline = Date().addingTimeInterval(patience)
        while true {
            do {
                let session = try await Self.open(with: keys, target: target, transport: other ?? transport)
                adopt(session)
                return session.isOwner == true ? .owner : .approver
            } catch Admin.Problem.refused(code: "not_confirmed", _) {
                return .waiting
            } catch Admin.Problem.refused(code: "unknown_device", _) {
                if Date() >= deadline { return .unknown }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                if Task.isCancelled { return .unknown }
            } catch {
                return .unanswered(Wording.text(for: error))
            }
        }
    }

    /// The same question on its own, with a fingerprint of its own.
    public func standing(reason: String) async throws -> Standing {
        try await unlocking.withUnlockedKeys(reason: reason) { keys in await self.standing(with: keys) }
    }

    // MARK: Read sessions

    private func adopt(_ opened: Admin.ReadSession) {
        session = opened
        transportKey = opened.transportKey
        isOwner = opened.isOwner ?? isOwner
        computer = opened.computer ?? computer
    }

    private func usableSession() async throws -> Admin.ReadSession {
        if let session, session.isUsable(now: Self.now) { return session }
        // Two screens loading at once share one prompt.
        if let opening { return try await opening.value }
        let (target, transport, unlocking) = (self.target, self.transport, self.unlocking)
        let task = Task {
            try await unlocking.withUnlockedKeys(reason: Self.readReason) { keys in
                try await Self.open(with: keys, target: target, transport: transport)
            }
        }
        opening = task
        defer { opening = nil }
        let opened = try await task.value
        adopt(opened)
        return opened
    }

    private static func open(with keys: UnlockedKeys, target: Target, transport: AdminTransport) async throws
        -> Admin.ReadSession
    {
        let readKey = Admin.newReadKey()
        let call = try Admin.prepare(
            op: "session.open",
            args: ["read_key": .string(B64U.encode(readKey.publicKey.x963Representation)), "ttl_s": .int(900)],
            brokerID: target.brokerID, deviceID: target.deviceID, transportKey: nil, signer: .device(keys), now: now)
        return try Admin.session(from: try await exchange(call, target: target, transport: transport), key: readKey)
    }

    /// `changes`: whether a lost answer leaves something in doubt. A read that got no answer changed nothing.
    private static func exchange(_ call: Admin.Prepared, target: Target, transport: AdminTransport, changes: Bool = false)
        async throws -> JSON
    {
        let answer: JSON
        do {
            answer = try await transport.send(call.envelope, callID: call.id)
        } catch let failure as AdminTransportFailure where !changes {
            throw AdminTransportFailure(status: failure.status, detail: failure.detail)
        }
        return try Admin.open(answer, for: call, brokerID: target.brokerID, brokerPublicKey: target.brokerPublicKey)
    }
}

/// Which way to a paired computer's admin API.
public enum AdminRoute: Equatable, Sendable {
    case loopback
    case relay

    /// Loopback only when both ids are known and equal. `SameMachine` reads an
    /// unknown id as "same" because that is the safe side for approving; here
    /// it would send calls meant for another computer to this one.
    public static func choose(brokerMachine: String, thisMachine: String) -> AdminRoute {
        !brokerMachine.isEmpty && brokerMachine == thisMachine ? .loopback : .relay
    }
}

/// Reading a long list a page at a time, because a relay carries at most 256 KB an answer.
public enum Paged {
    /// Every account in the vault. `fetch` runs `vault.list` with the arguments it is given.
    ///
    /// A page that is still too large is asked for again at half the size. An
    /// older computer ignores the page arguments and sends everything, with no `total`.
    public static func accounts(
        brief: Bool = false, limit: Int = 100, fetch: ([String: JSON]) async throws -> JSON
    ) async throws -> [JSON] {
        var limit = limit
        var offset = 0
        var out: [JSON] = []
        var seen = Set<String>()
        while true {
            var args: [String: JSON] = ["limit": .int(Int64(limit)), "offset": .int(Int64(offset))]
            if brief { args["brief"] = .bool(true) }
            let page: JSON
            do {
                page = try await fetch(args)
            } catch Admin.Problem.refused(code: "too_large", _) where limit > 1 {
                limit /= 2
                continue
            }
            let rows = page["accounts"]?.arrayValue ?? []
            for row in rows {
                // Something stored or removed between two pages moves the rest along by one.
                let key = (row["origin"]?.stringValue ?? "") + "\n" + (row["label"]?.stringValue ?? "")
                if seen.insert(key).inserted { out.append(row) }
            }
            offset += rows.count
            guard let total = page["total"]?.intValue, !rows.isEmpty, Int64(offset) < total else { return out }
        }
    }
}
