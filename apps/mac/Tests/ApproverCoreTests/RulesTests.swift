import XCTest

@testable import ApproverCore

final class RulesTests: XCTestCase {
    private func request(_ id: String = "r1", expires: Int64 = 100, keys: [(item: String, device: String)] = [], otp: Bool = false) throws
        -> ApprovalRequest
    {
        try ApprovalRequest(
            raw: .object([
                "v": .int(1), "id": .string(id), "broker_id": .string("b"), "expires_at": .int(expires),
                "origin": .string("https://a.example"), "account": .string("me"), "methods": .array([]),
                "agent": .object([:]), "reason": .string(""), "max_ttl_s": .int(0), "wants_otp": .bool(otp),
                "reply_key": .string(B64U.encode(SoftwareKeys().encryptionPublicKey)),
                "keys": .array(
                    keys.map {
                        .object(["item": .string($0.item), "device_id": .string($0.device), "epk": .string("e"), "ct": .string("c")])
                    }),
            ]))
    }

    // MARK: Site addresses

    func testTypedAddressesBecomeTheBrokersOrigins() {
        // Expected values from policy/engine.py origin_of.
        for (typed, origin) in [
            ("github.com", "https://github.com"), ("https://GitHub.com/login?x=1", "https://github.com"),
            ("https://a.example:443/", "https://a.example"), ("https://a.example:8443", "https://a.example:8443"),
            ("http://localhost:80", "http://localhost"), ("HTTP://localhost:3000/x", "http://localhost:3000"),
            ("https://a.example.", "https://a.example"), ("https://a_b.example", "https://a_b.example"),
            ("  https://xn--bcher-kva.example ", "https://xn--bcher-kva.example"), ("https://a.example:", "https://a.example"),
        ] {
            XCTAssertEqual(SiteAddress.origin(from: typed), origin, typed)
        }
        for typed in [
            "", "https://", "ftp://a.example", "javascript:alert(1)", "https://a b", "https://a.example:x", "https://a.example:99999",
            "https://u:p@a.example", "https://bücher.example", "https://a%2eexample", "https://a.example\\@b.example", "https://[::1]",
        ] {
            XCTAssertNil(SiteAddress.origin(from: typed), typed)
        }
    }

    // MARK: Who may change what

    func testOnlyStricterRulesAreEveryonesToSet() {
        func tightens(_ set: [String: JSON], unset: [String] = []) -> Bool {
            OwnerRule.tightens(set: set, unset: unset, methodsNow: ["password", "totp"])
        }
        XCTAssertTrue(tightens(["approval": .string("always"), "same_machine": .bool(false)]))
        XCTAssertTrue(tightens(["methods": .array([.string("password")])]))
        XCTAssertTrue(tightens(["blocked": .bool(true)]))
        XCTAssertFalse(tightens(["blocked": .bool(false)]))
        XCTAssertFalse(tightens(["methods": .array([.string("password"), .string("passkey")])]))
        XCTAssertFalse(tightens(["approval": .string("grant")]))
        XCTAssertFalse(tightens(["same_machine": .bool(false), "approvers": .array([.string("phone")])]))
        XCTAssertFalse(tightens(["same_machine": .int(0)]))
        XCTAssertFalse(tightens([:], unset: ["blocked"]))
    }

    // MARK: Requests

    func testKeyStanding() throws {
        XCTAssertEqual(try request().keyStanding(deviceID: "mac"), .notNeeded)
        let both = try request(keys: [("pw", "mac"), ("pw", "phone"), ("totp", "phone"), ("totp", "mac")])
        XCTAssertEqual(both.keyStanding(deviceID: "mac"), .held)
        // One of the two is not enough: the computer refuses an approval that leaves a key out, and that ends the request.
        XCTAssertEqual(try request(keys: [("pw", "mac"), ("pw", "phone"), ("totp", "phone")]).keyStanding(deviceID: "mac"), .missing)
        XCTAssertEqual(both.keyStanding(deviceID: "other"), .missing)
    }

    func testNothingIsSignedForAnExpiredRequest() throws {
        for verdict in [Verdict.approve, .deny] {
            XCTAssertThrowsError(
                try Decide.signedDecision(
                    for: try request(expires: 100), deviceID: "d", choice: Choice(verdict: verdict), now: 100, keys: SoftwareKeys())
            ) { XCTAssertEqual($0 as? Decide.Problem, .expired) }
        }
    }

    // MARK: Outcomes

    private func update(_ outcomes: inout Outcomes, _ shown: [ApprovalRequest], listed: Set<String>, at now: Int64) {
        outcomes.update(shown: shown.map { ($0.id, $0) }, listed: listed, askedAt: now, now: now)
    }

    func testARequestThatLeavesTheScreenIsAccountedFor() throws {
        var outcomes = Outcomes()
        let (early, late) = (try request("early", expires: 50), try request("late", expires: 500))
        update(&outcomes, [early, late], listed: ["early", "late"], at: 40)
        XCTAssertEqual(outcomes.entries, [])
        update(&outcomes, [early, late], listed: [], at: 60)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.answeredElsewhere, .expired])
    }

    func testAnAnsweredRequestStaysOffTheScreen() throws {
        var outcomes = Outcomes()
        let item = try request(expires: 500)
        outcomes.answered(item, id: item.id, verdict: .approve, now: 100)
        XCTAssertTrue(outcomes.isAnswered(item.id))
        // A list asked for before the answer arrived may still name it.
        update(&outcomes, [], listed: [item.id], at: 102)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.approved])
        update(&outcomes, [], listed: [], at: 110)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.approved])
    }

    func testAnAnswerTheComputerPassedOverIsSaidSo() throws {
        var outcomes = Outcomes()
        let item = try request(expires: 500)
        outcomes.answered(item, id: item.id, verdict: .approve, now: 100)
        update(&outcomes, [], listed: [item.id], at: 106)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.notAccepted])
        XCTAssertTrue(outcomes.isAnswered(item.id), "asking again would only be passed over again")
    }

    func testAnUnconfirmedAnswerIsNotCalledAnsweredElsewhere() throws {
        var outcomes = Outcomes()
        let item = try request(expires: 500)
        outcomes.unconfirmed(id: item.id, now: 100)
        update(&outcomes, [item], listed: [item.id], at: 101)
        XCTAssertEqual(outcomes.entries, [], "still listed, so it can be answered again")
        update(&outcomes, [item], listed: [], at: 104)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.unconfirmed])
        outcomes.answered(item, id: item.id, verdict: .approve, now: 105)
        XCTAssertEqual(outcomes.entries.map(\.ending), [.approved])
    }

    /// What `deliver` ends with when the relay answers each try in turn. Nil for delivered.
    private func delivery(_ replies: Error?...) async -> Error? {
        var left = replies
        do {
            try await RelayClient.deliver(pause: 0) { if let error = left.removeFirst() { throw error } }
            return nil
        } catch { return error }
    }

    func testALostReplyIsNeverTakenForSuccess() async {
        let gone = RelayClient.Failure(status: 404)
        for lost: Error in [URLError(.timedOut), URLError(.networkConnectionLost), RelayClient.Failure(status: 502)] {
            let ended = await delivery(lost, gone)
            XCTAssertTrue(ended is RelayClient.Unconfirmed, "\(lost)")
        }
        let silent = await delivery(URLError(.timedOut), URLError(.cannotConnectToHost), URLError(.cannotConnectToHost))
        XCTAssertTrue(silent is RelayClient.Unconfirmed)
    }

    func testAnAnswerThatNeverLeftIsSaidSo() async {
        let gone = RelayClient.Failure(status: 404)
        let late = await delivery(URLError(.notConnectedToInternet), gone)
        XCTAssertEqual(late as? RelayClient.Failure, gone)
        let down = await delivery(URLError(.cannotConnectToHost), URLError(.cannotConnectToHost), URLError(.cannotConnectToHost))
        XCTAssertTrue(down is URLError)
        let second = await delivery(URLError(.timedOut), nil)
        XCTAssertNil(second)
    }

    func testOnlyTheLastFewAreKept() throws {
        var outcomes = Outcomes()
        for n in 0..<9 { outcomes.answered(try request("r\(n)"), id: "r\(n)", verdict: .deny, now: Int64(n)) }
        XCTAssertEqual(outcomes.entries.map(\.id), ["r8", "r7", "r6", "r5", "r4"])
    }

    // MARK: Words and sizes

    func testFailuresAreInWords() {
        XCTAssertEqual(
            Wording.text(for: AdminTransportFailure(status: 0, detail: "no answer", mayHaveRun: true)),
            "no answer. It may have been done all the same: refresh to see")
        XCTAssertTrue(Wording.text(for: RelayClient.Failure(status: 403)).contains("pair with that computer again"))
        XCTAssertTrue(Wording.text(for: RelayClient.Failure(status: 404)).contains("expired"))
        // The broker names the problem; the way out is ours to say.
        let nobody = Wording.text(for: Admin.Problem.refused(code: "no_approver", message: "nothing could unlock this"))
        XCTAssertTrue(nobody.hasPrefix("nothing could unlock this. "))
        XCTAssertTrue(nobody.contains("pair another device"))
        XCTAssertEqual(Wording.sentence("done"), "done.")
        XCTAssertEqual(Wording.sentence("Give another device the keys first.\n"), "Give another device the keys first.")
    }

    func testWhatIsTriedAgain() {
        XCTAssertTrue(RelayClient.isPassing(RelayClient.Failure(status: 502)))
        XCTAssertTrue(RelayClient.isPassing(URLError(.networkConnectionLost)))
        XCTAssertFalse(RelayClient.isPassing(RelayClient.Failure(status: 404)))
        XCTAssertFalse(RelayClient.isPassing(CancellationError()))
    }

    func testWhatFitsThroughTheRelay() {
        XCTAssertTrue(LocalImport.fitsRelay(bytes: 87_000, sites: 700))  // 700 logins from Chrome
        XCTAssertFalse(LocalImport.fitsRelay(bytes: 200_000))
    }
}
