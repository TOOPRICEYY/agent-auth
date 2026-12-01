import CryptoKit
import XCTest

@testable import ApproverCore

/// The admin client against protocol/testvectors/admin-v1.json (made by the
/// Python broker) and against itself.
final class AdminTests: XCTestCase {
    lazy var vectors = try! VectorTests.load("admin-v1.json")

    func text(_ path: String...) -> String {
        var at = vectors
        for key in path { at = at[key]! }
        return at.stringValue!
    }

    func keys(_ name: String) throws -> SoftwareKeys {
        SoftwareKeys(encryption: try P256.KeyAgreement.PrivateKey(rawRepresentation: try B64U.decode(text(name))))
    }

    func testContextsMatchTheBroker() throws {
        XCTAssertEqual(String(decoding: try Admin.callInfo("callAAAAAAAAAAAAAAAAAA"), as: UTF8.self), text("call_info"))
        XCTAssertEqual(String(decoding: try Admin.resultInfo("callAAAAAAAAAAAAAAAAAA"), as: UTF8.self), text("result_info"))
        XCTAssertEqual(
            String(decoding: try Admin.secretInfo("callAAAAAAAAAAAAAAAAAA", field: "login"), as: UTF8.self), text("secret_info"))
    }

    func testABrokerAnswerOpens() throws {
        let replyKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: try B64U.decode(text("reply_private")))
        let call = Admin.Prepared(id: "callAAAAAAAAAAAAAAAAAA", envelope: .null, replyKey: replyKey)
        let data = try Admin.open(
            vectors["result"]!, for: call, brokerID: "brk_vectors", brokerPublicKey: text("broker_public_key"))
        XCTAssertEqual(data, vectors["result_body"]!["data"]!)
    }

    func testAnAnswerForAnotherCallOrBrokerOrKeyIsRefused() throws {
        let replyKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: try B64U.decode(text("reply_private")))
        let other = Admin.Prepared(id: "callBBBBBBBBBBBBBBBBBB", envelope: .null, replyKey: replyKey)
        XCTAssertThrowsError(
            try Admin.open(vectors["result"]!, for: other, brokerID: "brk_vectors", brokerPublicKey: text("broker_public_key"))
        ) { XCTAssertEqual($0 as? Admin.Problem, .notFromBroker) }
        let right = Admin.Prepared(id: "callAAAAAAAAAAAAAAAAAA", envelope: .null, replyKey: replyKey)
        XCTAssertThrowsError(
            try Admin.open(vectors["result"]!, for: right, brokerID: "brk_other", brokerPublicKey: text("broker_public_key")))
        XCTAssertThrowsError(
            try Admin.open(vectors["result"]!, for: right, brokerID: "brk_vectors", brokerPublicKey: text("device_public_key")))
        let wrongKey = Admin.Prepared(id: "callAAAAAAAAAAAAAAAAAA", envelope: .null, replyKey: P256.KeyAgreement.PrivateKey())
        XCTAssertThrowsError(
            try Admin.open(vectors["result"]!, for: wrongKey, brokerID: "brk_vectors", brokerPublicKey: text("broker_public_key"))
        ) { XCTAssertEqual($0 as? Admin.Problem, .unreadable) }
    }

    func testTheBrokersCallVerifiesAndOpens() throws {
        let call = vectors["call"]!["call"]!
        XCTAssertEqual(try call.canonicalString(), text("call_canonical"))
        XCTAssertTrue(
            Signing.verify(publicKey: text("device_public_key"), object: call, signature: vectors["call"]!["sig"]!.stringValue!))
        let payload = try Sealed.open(
            SealedBox(epk: call["payload"]!["epk"]!.stringValue!, ct: call["payload"]!["ct"]!.stringValue!),
            info: try Admin.callInfo(call["id"]!.stringValue!), keys: try keys("transport_private"))
        XCTAssertEqual(String(decoding: payload, as: UTF8.self), text("payload_plain"))
        let secret = try JSON.parse(payload)["args"]!["login"]!
        let plain = try Sealed.open(
            SealedBox(epk: secret["epk"]!.stringValue!, ct: secret["ct"]!.stringValue!),
            info: try Admin.secretInfo(call["id"]!.stringValue!, field: "login"), keys: try keys("transport_private"))
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), text("secret_plain"))
    }

    /// What this app builds, read the way the broker reads it.
    func testAPreparedCallIsWhatTheBrokerExpects() throws {
        let device = SoftwareKeys()
        let devicePublic = B64U.encode(device.signing.publicKey.x963Representation)
        let prepared = try Admin.prepare(
            op: "vault.put", args: ["origin": .string("https://github.com")],
            secrets: ["login": Data(#"{"password":"p","username":"u"}"#.utf8)], brokerID: "brk_vectors",
            deviceID: "dev_vectors", transportKey: text("transport_public_key"), signer: .device(device), now: 1_764_600_000)
        let call = prepared.envelope["call"]!
        XCTAssertTrue(Signing.verify(publicKey: devicePublic, object: call, signature: prepared.envelope["sig"]!.stringValue!))
        XCTAssertEqual(call["kind"], .string("admin_call"))
        XCTAssertEqual(call["v"], .int(1))
        XCTAssertNil(call["session"])  // absent, never null
        XCTAssertNil(call["op"])  // sealed, not in the clear
        XCTAssertEqual(call["expires_at"]!.intValue! - call["issued_at"]!.intValue!, Admin.lifetime)
        XCTAssertEqual(prepared.id.count, 22)

        let payload = try JSON.parse(
            try Sealed.open(
                SealedBox(epk: call["payload"]!["epk"]!.stringValue!, ct: call["payload"]!["ct"]!.stringValue!),
                info: try Admin.callInfo(prepared.id), keys: try keys("transport_private")))
        XCTAssertEqual(payload["op"], .string("vault.put"))
        let box = payload["args"]!["login"]!
        let secret = try Sealed.open(
            SealedBox(epk: box["epk"]!.stringValue!, ct: box["ct"]!.stringValue!),
            info: try Admin.secretInfo(prepared.id, field: "login"), keys: try keys("transport_private"))
        XCTAssertEqual(String(decoding: secret, as: UTF8.self), #"{"password":"p","username":"u"}"#)
        // Not openable as another field.
        XCTAssertThrowsError(
            try Sealed.open(
                SealedBox(epk: box["epk"]!.stringValue!, ct: box["ct"]!.stringValue!),
                info: try Admin.secretInfo(prepared.id, field: "totp"), keys: try keys("transport_private")))
    }

    func testOnlySessionOpenGoesInTheClear() throws {
        let device = SoftwareKeys()
        let open = try Admin.prepare(
            op: "session.open", args: ["read_key": .string("k"), "ttl_s": .int(900)], brokerID: "b", deviceID: "d",
            transportKey: nil, signer: .device(device), now: 1)
        XCTAssertEqual(open.envelope["call"]!["op"], .string("session.open"))
        XCTAssertNil(open.envelope["call"]!["payload"])
        XCTAssertThrowsError(
            try Admin.prepare(op: "vault.list", brokerID: "b", deviceID: "d", transportKey: nil, signer: .device(device), now: 1))
    }

    func testReadSessionsSignWithTheDelegatedKey() throws {
        let key = Admin.newReadKey()
        let session = try Admin.session(
            from: .object([
                "session": .string("ses_1"), "expires_at": .int(1000),
                "transport_key": .string(text("transport_public_key")),
            ]), key: key)
        let call = try Admin.prepare(
            op: "vault.list", brokerID: "b", deviceID: "d", transportKey: session.transportKey, signer: session.signer, now: 1)
        let body = call.envelope["call"]!
        XCTAssertEqual(body["session"], .string("ses_1"))
        // The reply key is the session key itself, as the broker expects.
        XCTAssertEqual(body["reply_key"], .string(B64U.encode(key.publicKey.x963Representation)))
        XCTAssertTrue(
            Signing.verify(
                publicKey: B64U.encode(key.publicKey.x963Representation), object: body,
                signature: call.envelope["sig"]!.stringValue!))
        XCTAssertTrue(session.isUsable(now: 900))
        XCTAssertFalse(session.isUsable(now: 990))
    }
}
