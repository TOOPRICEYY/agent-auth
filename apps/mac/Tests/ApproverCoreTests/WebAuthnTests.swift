import CryptoKit
import XCTest

@testable import ApproverCore

/// Enclave mode against protocol/testvectors ("webauthn" in broker-v1.json,
/// and device-webauthn-v1.json from the phone app). A fixed software key
/// stands in for the Secure Enclave, so the bytes can be compared exactly.
final class WebAuthnTests: XCTestCase {
    lazy var vectors = try! VectorTests.load("broker-v1.json")["webauthn"]!
    lazy var phone = try! VectorTests.load("device-webauthn-v1.json")

    func text(_ json: JSON, _ path: String...) -> String {
        var at = json
        for key in path { at = at[key]! }
        return at.stringValue!
    }

    struct FixedKeys: PasskeyKeys {
        let key: P256.Signing.PrivateKey
        func createKey(credentialID: String) throws -> Data { key.publicKey.x963Representation }
        func sign(credentialID: String, message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
    }

    var keys: FixedKeys {
        FixedKeys(key: try! P256.Signing.PrivateKey(rawRepresentation: try! B64U.decode(text(vectors, "passkey_secret"))))
    }

    var held: [HeldPasskey] {
        [
            HeldPasskey(
                credentialID: text(vectors, "stored", "credential_id"), rpID: text(vectors, "stored", "rp_id"),
                origin: text(vectors, "stored", "origin"), account: "work", userName: "gabriel", brokerID: "brk_test",
                createdAt: 1_800_000_000)
        ]
    }

    func request(_ v: JSON) throws -> ApprovalRequest { try ApprovalRequest(raw: v["request"]!) }

    func testBrokerSignedTheCeremonies() throws {
        let key = text(try VectorTests.load("broker-v1.json"), "broker_public_key")
        for name in ["get", "create"] {
            XCTAssertTrue(Signing.verify(publicKey: key, object: vectors[name]!["request"]!, signature: text(vectors, name, "sig")))
        }
    }

    func testSignInBuildsTheSameBytes() throws {
        let plan = try WebAuthn.plan(try request(vectors["get"]!), deviceID: "dev_test", held: held)
        guard case .get(_, _, let auth, let message) = plan else { return XCTFail("not a sign-in") }
        XCTAssertEqual(B64U.encode(auth), text(vectors, "get", "authenticator_data"))
        XCTAssertEqual(B64U.encode(message), text(vectors, "get", "message"))
        // And the signature verifies as a site would check it.
        let (result, created) = try WebAuthn.perform(
            plan, request: try request(vectors["get"]!), brokerID: "brk_test", keys: keys, now: 1, newCredentialID: Data())
        XCTAssertNil(created)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: try B64U.decode(text(result, "signature")))
        XCTAssertTrue(keys.key.publicKey.isValidSignature(signature, for: message))
    }

    func testNewKeyBuildsTheSameBytes() throws {
        let req = try request(vectors["create"]!)
        let plan = try WebAuthn.plan(req, deviceID: "dev_test", held: [])
        XCTAssertEqual(plan, .create(rpID: "github.com", userName: "gabriel"))
        let (result, created) = try WebAuthn.perform(
            plan, request: req, brokerID: "brk_test", keys: keys, now: 7,
            newCredentialID: try B64U.decode(text(vectors, "credential_id")))
        XCTAssertEqual(text(result, "authenticator_data"), text(vectors, "create", "authenticator_data"))
        XCTAssertEqual(text(result, "public_key"), text(vectors, "passkey_public_key"))
        XCTAssertEqual(created?.rpID, "github.com")
        XCTAssertEqual(created?.origin, req.origin)
    }

    func testRefusesEveryBadCeremony() throws {
        let expected: [String: CeremonyProblem] = [
            "origin_differs": .badClientData, "wrong_type": .badClientData, "cross_origin": .badClientData,
            "short_challenge": .badClientData, "rp_id_foreign": .rpIDMismatch, "rp_id_suffix_trick": .rpIDMismatch,
            "other_device": .otherDevice, "not_held": .notHeld, "insecure_origin": .insecureOrigin,
        ]
        let refuse = vectors["refuse"]!.objectValue!
        XCTAssertEqual(Set(refuse.keys), Set(expected.keys))
        for (name, v) in refuse {
            XCTAssertThrowsError(try WebAuthn.plan(try request(v), deviceID: "dev_test", held: held), name) { error in
                XCTAssertEqual(error as? CeremonyProblem, expected[name], name)
            }
        }
    }

    func testDecisionCarriesTheResultOnlyWhenThereIsOne() throws {
        let req = try request(vectors["get"]!)
        let device = SoftwareKeys()
        XCTAssertThrowsError(
            try Decide.signedDecision(for: req, deviceID: "dev_test", choice: Choice(verdict: .approve), now: 1, keys: device))
        let deny = try Decide.signedDecision(for: req, deviceID: "dev_test", choice: Choice(verdict: .deny), now: 1, keys: device)
        XCTAssertNil(deny["decision"]!["webauthn"])
        let plan = try WebAuthn.plan(req, deviceID: "dev_test", held: held)
        let (result, _) = try WebAuthn.perform(plan, request: req, brokerID: "brk_test", keys: keys, now: 1, newCredentialID: Data())
        let approve = try Decide.signedDecision(
            for: req, deviceID: "dev_test", choice: Choice(verdict: .approve), now: 1, keys: device, webauthn: result)
        XCTAssertEqual(approve["decision"]!["webauthn"], result)
        XCTAssertEqual(text(approve, "decision", "scope"), "once")
    }

    func testPhoneDecisionVerifies() throws {
        XCTAssertTrue(
            Signing.verify(publicKey: text(phone, "device_public_key"), object: phone["decision"]!, signature: text(phone, "sig")))
        XCTAssertEqual(text(phone, "decision", "webauthn", "authenticator_data"), text(vectors, "get", "authenticator_data"))
    }

    func testSiteIDsMatchTheWayBrowsersDo() {
        XCTAssertTrue(WebAuthn.rpIDMatches("github.com", origin: "https://gist.github.com"))
        XCTAssertFalse(WebAuthn.rpIDMatches("hub.com", origin: "https://github.com"))
        XCTAssertFalse(WebAuthn.rpIDMatches("", origin: "https://github.com"))
    }
}
