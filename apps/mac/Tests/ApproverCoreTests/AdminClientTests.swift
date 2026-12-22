import CryptoKit
import XCTest

@testable import ApproverCore

/// A broker small enough to read: it answers admin calls the way `admin_api/core.py` does.
private final class FakeBroker: AdminTransport, @unchecked Sendable {
    let signing = P256.Signing.PrivateKey()
    var transportKey = P256.KeyAgreement.PrivateKey()
    var owner: Bool? = true
    /// What `session.open` is refused with, one per call, before it is allowed.
    var openRefusals: [String] = []
    var handle: (String, JSON) throws -> JSON = { _, _ in .object([:]) }
    private(set) var ops: [String] = []
    private var sessions: [String: Bool] = [:]
    private let lock = NSLock()

    struct Refusal: Error { let code: String }

    var publicKey: String { B64U.encode(signing.publicKey.x963Representation) }

    /// As when the daemon restarts: its read sessions are gone.
    func restart() { lock.withLock { sessions = [:] } }

    func send(_ envelope: JSON, callID: String) async throws -> JSON {
        try lock.withLock { try answer(envelope) }
    }

    private func answer(_ envelope: JSON) throws -> JSON {
        let call = envelope["call"]!
        let id = call["id"]!.stringValue!
        var body: JSON
        do {
            body = .object(["ok": .bool(true), "data": try run(call)])
        } catch let refusal as Refusal {
            body = .object(["ok": .bool(false), "error": .object(["code": .string(refusal.code), "message": .string("no: " + refusal.code)])])
        }
        let box = try Sealed.seal(to: call["reply_key"]!.stringValue!, plaintext: try body.canonicalData(), info: try Admin.resultInfo(id))
        let result = JSON.object([
            "v": .int(1), "kind": .string("admin_result"), "call_id": .string(id), "broker_id": .string("brk"),
            "issued_at": .int(1), "box": .object(["epk": .string(box.epk), "ct": .string(box.ct)]),
        ])
        let sig = try signing.signature(for: try result.canonicalData()).rawRepresentation
        return .object(["result": result, "sig": .string(B64U.encode(sig))])
    }

    private func run(_ call: JSON) throws -> JSON {
        if call["op"]?.stringValue == "session.open" {
            ops.append("session.open")
            if !openRefusals.isEmpty { throw Refusal(code: openRefusals.removeFirst()) }
            let id = "rs_\(ops.count)"
            sessions[id] = true
            var data: [String: JSON] = [
                "session": .string(id), "expires_at": .int(Int64(Date().timeIntervalSince1970) + 900),
                "transport_key": .string(B64U.encode(transportKey.publicKey.x963Representation)), "computer": .string("mini"),
            ]
            if let owner { data["you_are_owner"] = .bool(owner) }
            return .object(data)
        }
        if let session = call["session"]?.stringValue, sessions[session] == nil { throw Refusal(code: "session_expired") }
        let box = SealedBox(epk: call["payload"]!["epk"]!.stringValue!, ct: call["payload"]!["ct"]!.stringValue!)
        let info = try Admin.callInfo(call["id"]!.stringValue!)
        guard let plain = try? Sealed.open(box, info: info, keys: SoftwareKeys(encryption: transportKey)) else {
            throw Refusal(code: "bad_payload")
        }
        let payload = try JSON.parse(plain)
        ops.append(payload["op"]!.stringValue!)
        return try handle(payload["op"]!.stringValue!, payload["args"]!)
    }
}

private final class Finger: KeyUnlocking, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [String] = []
    var cancels = false
    var reasons: [String] { lock.withLock { asked } }

    func withUnlockedKeys<T: Sendable>(reason: String, _ work: @escaping @Sendable (UnlockedKeys) async throws -> T)
        async throws -> T
    {
        lock.withLock { asked.append(reason) }
        // Long enough for a second caller to arrive while the prompt is up.
        try await Task.sleep(nanoseconds: 50_000_000)
        if cancels { throw KeyUseCancelled() }
        return try await work(SoftwareKeys())
    }
}

final class AdminClientTests: XCTestCase {
    private let broker = FakeBroker()
    private let finger = Finger()

    private func client() -> AdminClient {
        AdminClient(
            target: .init(brokerID: "brk", brokerPublicKey: broker.publicKey, deviceID: "dev"), transport: broker, unlocking: finger)
    }

    func testReadsShareOneFingerprint() async throws {
        let client = client()
        async let first = client.read("status.get")
        async let second = client.read("devices.list")
        _ = try await (first, second)
        _ = try await client.read("vault.list")
        XCTAssertEqual(finger.reasons, [AdminClient.readReason])
        let (owner, computer) = (await client.isOwner, await client.computer)
        XCTAssertEqual(owner, true)
        XCTAssertEqual(computer, "mini")
    }

    func testARestartedBrokerCostsOneMoreFingerprintAndNoError() async throws {
        let client = client()
        _ = try await client.read("status.get")
        broker.restart()
        _ = try await client.read("status.get")
        XCTAssertEqual(finger.reasons.count, 2)
    }

    func testAChangeWithNoSessionYetTakesOneFingerprint() async throws {
        let client = client()
        try await client.write("security.lockout", ["hours": .int(1)], reason: "lock")
        XCTAssertEqual(finger.reasons, ["lock"])
        XCTAssertEqual(broker.ops, ["session.open", "security.lockout"])
        _ = try await client.read("status.get")  // the session that change opened is good for reading
        XCTAssertEqual(finger.reasons, ["lock"])
    }

    func testANewTransportKeyIsLearnedWithinTheSameChange() async throws {
        let client = client()
        _ = try await client.read("status.get")
        broker.transportKey = P256.KeyAgreement.PrivateKey()
        try await client.write("security.lockout", reason: "lock")
        XCTAssertEqual(broker.ops.filter { $0 == "security.lockout" }.count, 1)
        XCTAssertEqual(finger.reasons.count, 2)
    }

    func testARefusalIsNotTriedAgain() async throws {
        broker.handle = { _, _ in throw FakeBroker.Refusal(code: "owner_only") }
        let client = client()
        do {
            try await client.write("security.unlock", reason: "unlock")
            XCTFail("not refused")
        } catch {
            XCTAssertEqual(Wording.text(for: error), "only the owner (the first approver paired with that computer) can do this")
        }
        XCTAssertEqual(broker.ops.filter { $0 == "security.unlock" }.count, 1)
        // It said this Mac was the owner, and has now refused it as one.
        let owner = await client.isOwner
        XCTAssertEqual(owner, false)
    }

    func testACancelledPromptSendsNothing() async throws {
        finger.cancels = true
        let client = client()
        do {
            _ = try await client.read("status.get")
            XCTFail("not cancelled")
        } catch { XCTAssertTrue(error is KeyUseCancelled) }
        XCTAssertEqual(broker.ops, [])
        finger.cancels = false
        _ = try await client.read("status.get")  // and the next try starts afresh
    }

    func testOnlyALostChangeIsInDoubt() async throws {
        let client = client()
        _ = try await client.read("status.get")
        broker.handle = { _, _ in throw AdminTransportFailure(status: 0, detail: "is it running?", mayHaveRun: true) }
        for change in [false, true] {
            do {
                _ = change ? try await client.write("security.lockout", reason: "lock") : try await client.read("status.get")
                XCTFail("answered")
            } catch {
                XCTAssertEqual(
                    Wording.text(for: error),
                    change ? "is it running? It may have been done all the same: refresh to see" : "is it running?")
            }
        }
    }

    func testStandingAfterPairing() async throws {
        func standing(_ refusals: [String], patience: TimeInterval = 0) async -> Standing {
            broker.openRefusals = refusals
            return await client().standing(with: SoftwareKeys(), patience: patience)
        }
        var now = await standing([])
        XCTAssertEqual(now, .owner)
        broker.owner = false
        now = await standing([])
        XCTAssertEqual(now, .approver)
        now = await standing(["not_confirmed"])
        XCTAssertEqual(now, .waiting)
        now = await standing(["unknown_device"])
        XCTAssertEqual(now, .unknown)
        // The computer needs a moment to record a new device.
        now = await standing(["unknown_device", "not_confirmed"], patience: 10)
        XCTAssertEqual(now, .waiting)
        now = await standing(["expired"])
        XCTAssertEqual(now, .unanswered("no: expired"))
    }

    // MARK: Pages

    private func account(_ n: Int) -> JSON { .object(["origin": .string("https://s\(n).example"), "label": .string("a")]) }

    func testAccountsComeInPagesThatShrinkWhenTooLarge() async throws {
        let all = (0..<700).map { account($0) }
        var limits: [Int] = []
        let got = try await Paged.accounts(limit: 400) { args in
            let limit = Int(args["limit"]!.intValue!)
            let offset = Int(args["offset"]!.intValue!)
            limits.append(limit)
            if limit > 100 { throw Admin.Problem.refused(code: "too_large", message: "") }
            return .object(["accounts": .array(Array(all[offset..<min(700, offset + limit)])), "total": .int(700)])
        }
        XCTAssertEqual(got, all)
        XCTAssertEqual(limits.prefix(4), [400, 200, 100, 100])
    }

    func testAccountsFromAnOlderComputerAndAShiftingList() async throws {
        // No `total`: it sent everything, whatever was asked.
        let old = try await Paged.accounts { _ in .object(["accounts": .array([self.account(1), self.account(2)])]) }
        XCTAssertEqual(old.count, 2)
        // One stored in between moves the second page along by one; nothing shows twice, and it ends.
        let shifted = try await Paged.accounts(limit: 2) { args in
            args["offset"] == .int(0)
                ? .object(["accounts": .array([self.account(1), self.account(2)]), "total": .int(4)])
                : .object(["accounts": .array(args["offset"] == .int(2) ? [self.account(2), self.account(3)] : []), "total": .int(5)])
        }
        XCTAssertEqual(shifted, [account(1), account(2), account(3)])
    }

    func testRoutes() {
        XCTAssertEqual(AdminRoute.choose(brokerMachine: "a", thisMachine: "a"), .loopback)
        XCTAssertEqual(AdminRoute.choose(brokerMachine: "a", thisMachine: "b"), .relay)
        // A computer that could not tell its id is somewhere else until shown otherwise.
        XCTAssertEqual(AdminRoute.choose(brokerMachine: "", thisMachine: "a"), .relay)
        XCTAssertEqual(AdminRoute.choose(brokerMachine: "", thisMachine: ""), .relay)
    }
}
