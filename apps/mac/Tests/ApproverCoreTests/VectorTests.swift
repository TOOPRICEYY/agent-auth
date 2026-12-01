import CryptoKit
import XCTest

@testable import ApproverCore

/// Checks this implementation against protocol/testvectors, which hold boxes
/// and signatures produced by the Python broker and the phone app. Passing
/// here means the three implementations agree byte for byte.
final class VectorTests: XCTestCase {
    static func load(_ name: String) throws -> JSON {
        // apps/mac/Tests/ApproverCoreTests/VectorTests.swift -> repository root
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { url.deleteLastPathComponent() }
        url.appendPathComponent("protocol/testvectors/\(name)")
        return try JSON.parse(try Data(contentsOf: url))
    }

    lazy var broker = try! VectorTests.load("broker-v1.json")
    lazy var device = try! VectorTests.load("device-v1.json")

    func text(_ json: JSON, _ path: String...) -> String {
        var at = json
        for key in path { at = at[key]! }
        return at.stringValue!
    }

    func softwareKeys(encSecret: String) throws -> SoftwareKeys {
        SoftwareKeys(encryption: try P256.KeyAgreement.PrivateKey(rawRepresentation: try B64U.decode(encSecret)))
    }

    func testCanonicalFormMatchesTheBroker() throws {
        XCTAssertEqual(try broker["request"]!.canonicalString(), text(broker, "canonical"))
        XCTAssertEqual(Signing.sha256B64U(try broker["request"]!.canonicalData()), text(broker, "request_hash"))
    }

    func testBrokerSignatureVerifies() throws {
        let key = text(broker, "broker_public_key")
        XCTAssertTrue(Signing.verify(publicKey: key, object: broker["request"]!, signature: text(broker, "sig")))
        XCTAssertTrue(
            Signing.verify(
                publicKey: key, object: broker["transfer"]!["request"]!, signature: text(broker, "transfer", "sig")))
        // One changed field and it no longer verifies.
        var fields = broker["request"]!.objectValue!
        fields["origin"] = .string("https://github.com.evil.example")
        XCTAssertFalse(Signing.verify(publicKey: key, object: .object(fields), signature: text(broker, "sig")))
    }

    func testPhoneSignatureVerifies() throws {
        XCTAssertTrue(
            Signing.verify(
                publicKey: text(device, "device_public_key"), object: device["decision"]!, signature: text(device, "sig")))
    }

    func testOpensAKeyTheBrokerSealed() throws {
        let request = try ApprovalRequest(raw: broker["request"]!)
        let keys = try softwareKeys(encSecret: text(broker, "device_enc_secret"))
        let wrapped = request.keys.first { $0.deviceID == "dev_test" }!
        let info = try Sealed.vaultKeyInfo(origin: request.origin, account: request.account, item: wrapped.item)
        XCTAssertEqual(try Sealed.open(wrapped.box, info: info, keys: keys), try B64U.decode(text(broker, "item_key")))
        // The same box under another site's context does not open.
        let other = try Sealed.vaultKeyInfo(origin: "https://example.com", account: request.account, item: wrapped.item)
        XCTAssertThrowsError(try Sealed.open(wrapped.box, info: other, keys: keys))
    }

    func testOpensAKeyThePhoneReleased() throws {
        let released = device["decision"]!["keys"]!.arrayValue![0]
        let box = SealedBox(epk: released["epk"]!.stringValue!, ct: released["ct"]!.stringValue!)
        let reply = try softwareKeys(encSecret: text(broker, "reply_secret"))
        let info = try Sealed.replyKeyInfo(requestID: "req_test_0001", item: "itm_test")
        XCTAssertEqual(try Sealed.open(box, info: info, keys: reply), try B64U.decode(text(broker, "item_key")))
    }

    func testPairingProofMatchesTheBroker() throws {
        let d = broker["pairing"]!["device"]!
        let device = PairingDevice(
            deviceID: d["device_id"]!.stringValue!, name: d["name"]!.stringValue!,
            publicKey: d["public_key"]!.stringValue!, encPublicKey: d["enc_public_key"]!.stringValue!,
            kind: d["kind"]!.stringValue!, machineID: d["machine_id"]!.stringValue!)
        XCTAssertEqual(try device.proof(secret: text(broker, "pairing", "secret")), text(broker, "pairing", "proof"))
    }

    func testAnApprovalTheBrokerCanUse() throws {
        let request = try ApprovalRequest(raw: broker["request"]!)
        let signing = P256.Signing.PrivateKey()
        let keys = SoftwareKeys(
            signing: signing,
            encryption: try P256.KeyAgreement.PrivateKey(rawRepresentation: try B64U.decode(text(broker, "device_enc_secret"))))
        let signed = try Decide.signedDecision(
            for: request, deviceID: "dev_test", choice: Choice(verdict: .approve, ttl: 999_999), now: 1_800_000_010, keys: keys)
        let decision = signed["decision"]!
        XCTAssertTrue(
            Signing.verify(
                publicKey: B64U.encode(signing.publicKey.x963Representation), object: decision,
                signature: signed["sig"]!.stringValue!))
        XCTAssertEqual(decision["request_hash"]!.stringValue, text(broker, "request_hash"))
        XCTAssertEqual(decision["ttl_s"]!.intValue, 3600, "never longer than the computer's policy allows")
        XCTAssertEqual(decision["scope"]!.stringValue, "timed")
        XCTAssertEqual(decision["otp"], .null)
        // Only the key addressed to this device is released, and the broker's
        // one-time reply key opens it.
        let released = decision["keys"]!.arrayValue!
        XCTAssertEqual(released.count, 1)
        let box = SealedBox(epk: released[0]["epk"]!.stringValue!, ct: released[0]["ct"]!.stringValue!)
        let reply = try softwareKeys(encSecret: text(broker, "reply_secret"))
        let info = try Sealed.replyKeyInfo(requestID: request.id, item: "itm_test")
        XCTAssertEqual(try Sealed.open(box, info: info, keys: reply), try B64U.decode(text(broker, "item_key")))
    }

    func testADenyReleasesNothing() throws {
        let request = try ApprovalRequest(raw: broker["request"]!)
        let keys = try softwareKeys(encSecret: text(broker, "device_enc_secret"))
        let signed = try Decide.signedDecision(
            for: request, deviceID: "dev_test", choice: Choice(verdict: .deny, ttl: 3600, otp: "123456"),
            now: 1_800_000_010, keys: keys)
        let decision = signed["decision"]!
        XCTAssertEqual(decision["verdict"]!.stringValue, "deny")
        XCTAssertEqual(decision["keys"], .array([]))
        XCTAssertEqual(decision["otp"], .null)
        XCTAssertEqual(decision["ttl_s"]!.intValue, 0)
    }

    func testClassify() throws {
        let brokerKey = Broker(id: "brk_test", publicKey: text(broker, "broker_public_key"))
        let envelope = JSON.object(["request": broker["request"]!, "sig": broker["sig"]!])
        guard case .approval(let request) = Inbox.classify(envelope: envelope, broker: brokerKey, now: 1_800_000_001) else {
            return XCTFail("a valid request was not accepted")
        }
        XCTAssertEqual(request.origin, "https://github.com")
        XCTAssertEqual(Inbox.classify(envelope: envelope, broker: brokerKey, now: 1_800_000_120), .ignore, "expired")

        var forged = broker["request"]!.objectValue!
        forged["account"] = .string("someone else")
        XCTAssertEqual(
            Inbox.classify(
                envelope: .object(["request": .object(forged), "sig": broker["sig"]!]), broker: brokerKey, now: 1_800_000_001),
            .dropped)
        XCTAssertEqual(
            Inbox.classify(
                envelope: envelope, broker: Broker(id: "brk_other", publicKey: brokerKey.publicKey), now: 1_800_000_001),
            .dropped)
        XCTAssertEqual(Inbox.classify(envelope: .object([:]), broker: brokerKey, now: 0), .dropped)
        XCTAssertEqual(Inbox.classify(envelope: .string("hello"), broker: brokerKey, now: 0), .dropped)

        // A key transfer is validly signed but is not a sign-in request.
        let transfer = JSON.object(["request": broker["transfer"]!["request"]!, "sig": broker["transfer"]!["sig"]!])
        XCTAssertEqual(Inbox.classify(envelope: transfer, broker: brokerKey, now: 1_800_000_001), .ignore)
    }
}
