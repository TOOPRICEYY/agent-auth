import CryptoKit
import XCTest

@testable import ApproverCore

final class CoreTests: XCTestCase {
    func testBase64URL() throws {
        XCTAssertEqual(B64U.encode(Data([0xfb, 0xff, 0xfe])), "-__-")
        XCTAssertEqual(try B64U.decode("-__-"), Data([0xfb, 0xff, 0xfe]))
        XCTAssertEqual(try B64U.decode("AQ"), Data([1]))
        XCTAssertEqual(try B64U.decode("AQ=="), Data([1]))
        XCTAssertThrowsError(try B64U.decode("A"))
        XCTAssertThrowsError(try B64U.decode("AQ+/"))
        XCTAssertThrowsError(try B64U.decode("AQ AQ"))
    }

    func testCanonicalForm() throws {
        let value = try JSON.parse(#"{ "b": [1, true, null, "x"], "a": {"z": -5, "y": "é\n\"\\\u0001é 😀 😀"} }"#)
        XCTAssertEqual(
            try value.canonicalString(),
            "{\"a\":{\"y\":\"é\\n\\\"\\\\\\u0001é 😀 😀\",\"z\":-5},\"b\":[1,true,null,\"x\"]}")
    }

    func testParserRefusesWhatMustNotBeSigned() {
        for bad in [
            #"{"a": 1.5}"#, #"{"a": 1e3}"#, #"{"a": 1, "a": 2}"#, #"{"a": 01}"#, #"{"a": 9007199254740992}"#,
            #"{"a": "\ud83d"}"#, #"{"a": 1} x"#, #"{"a": }"#, "", #"{"a": "unterminated}"#, "[1,]",
        ] {
            XCTAssertThrowsError(try JSON.parse(bad), bad)
        }
        XCTAssertThrowsError(try JSON.object(["é": .int(1)]).canonicalString())
        XCTAssertThrowsError(try JSON.parse(String(repeating: "[", count: 100) + String(repeating: "]", count: 100)))
    }

    func testSealAndOpen() throws {
        let keys = SoftwareKeys()
        let info = Data("context".utf8)
        let box = try Sealed.seal(to: B64U.encode(keys.encryptionPublicKey), plaintext: Data("secret".utf8), info: info)
        XCTAssertEqual(try Sealed.open(box, info: info, keys: keys), Data("secret".utf8))
        XCTAssertThrowsError(try Sealed.open(box, info: Data("other".utf8), keys: keys))
        XCTAssertThrowsError(try Sealed.open(box, info: info, keys: SoftwareKeys()))
        var bytes = try B64U.decode(box.ct)
        bytes[bytes.count - 1] ^= 1
        XCTAssertThrowsError(try Sealed.open(SealedBox(epk: box.epk, ct: B64U.encode(bytes)), info: info, keys: keys))
        XCTAssertThrowsError(try Sealed.open(SealedBox(epk: "AAAA", ct: box.ct), info: info, keys: keys))
    }

    func testPairingLink() throws {
        func link(_ body: String) -> String { "agentauth://pair#" + B64U.encode(Data(body.utf8)) }
        let good =
            #"{"v":2,"relay":"https://r.example","mailbox":"m","device_token":"t","broker_id":"b","broker_pub":"p","secret":"s","broker_machine":"abc"}"#
        let offer = try PairingOffer(link: "  " + link(good) + "\n")
        XCTAssertEqual(offer.relay, "https://r.example")
        XCTAssertEqual(offer.brokerMachine, "abc")
        func problem(_ text: String) -> PairingOffer.Problem? {
            do { _ = try PairingOffer(link: text); return nil } catch { return error as? PairingOffer.Problem }
        }
        XCTAssertEqual(problem("https://example.com"), .notAPairingLink)
        XCTAssertEqual(problem(link(good.replacingOccurrences(of: #""v":2"#, with: #""v":1"#))), .olderBroker)
        XCTAssertEqual(problem(link(good.replacingOccurrences(of: #""v":2"#, with: #""v":3"#))), .newerBroker)
        XCTAssertEqual(problem(link(good.replacingOccurrences(of: "https://r.example", with: "javascript:1"))), .badRelay)
        XCTAssertEqual(problem(link(good.replacingOccurrences(of: #""secret":"s","#, with: ""))), .incomplete)
        XCTAssertEqual(problem("agentauth://pair#!!!"), .unreadable)
    }

    func testMachineFingerprintMatchesTheBroker() {
        // Value computed by src/agent_auth/machine.py for the same input.
        XCTAssertEqual(
            Machine.fingerprint(ofPlatformUUID: " 564D9A3C-1B2F-4E5A-9C7D-0123456789AB\n"),
            "e6c05440be16852fa45aa1918c564ff3")
        XCTAssertEqual(Machine.fingerprint(ofPlatformUUID: "  "), "")
    }

    func testSameMachineRule() {
        let site = "https://github.com"
        XCTAssertEqual(SameMachine.standing(brokerMachine: "a", thisMachine: "b", origin: site, allowed: []), .separate)
        XCTAssertEqual(SameMachine.standing(brokerMachine: "a", thisMachine: "a", origin: site, allowed: []), .blocked)
        XCTAssertEqual(SameMachine.standing(brokerMachine: "a", thisMachine: "a", origin: site, allowed: [site]), .allowed)
        XCTAssertEqual(
            SameMachine.standing(brokerMachine: "a", thisMachine: "a", origin: site, allowed: ["https://other.example"]),
            .blocked)
        // Not knowing is not the same as knowing they differ.
        XCTAssertEqual(SameMachine.standing(brokerMachine: "", thisMachine: "b", origin: site, allowed: []), .blocked)
        XCTAssertEqual(SameMachine.standing(brokerMachine: "a", thisMachine: "", origin: site, allowed: []), .blocked)
    }

    func testDeviceCard() throws {
        let device = PairingDevice(deviceID: "dev_1", name: "Mac", publicKey: "PK", encPublicKey: "EK", machineID: "m")
        let uri = try device.cardURI()
        XCTAssertTrue(uri.hasPrefix("agentauth://device#"))
        let body = try JSON.parse(try B64U.decode(String(uri.dropFirst("agentauth://device#".count))))
        XCTAssertEqual(body["v"]?.intValue, 1)
        XCTAssertEqual(body["enc_public_key"]?.stringValue, "EK")
        // The phone signs these two as scanned; the computer cannot relabel this Mac.
        XCTAssertEqual(body["kind"]?.stringValue, "mac")
        XCTAssertEqual(body["machine_id"]?.stringValue, "m")
        XCTAssertNil(body["proof"])
    }

    func testOTPIsSealedOnlyWhenAsked() throws {
        let reply = SoftwareKeys()
        func request(wantsOTP: Bool) throws -> ApprovalRequest {
            try ApprovalRequest(
                raw: .object([
                    "v": .int(1), "id": .string("req_1"), "broker_id": .string("b"), "created_at": .int(1),
                    "expires_at": .int(100), "origin": .string("https://a.example"), "account": .string("me"),
                    "methods": .array([.string("otp")]),
                    "agent": .object(["client": .string("c"), "session": .string("s")]), "reason": .string(""),
                    "max_ttl_s": .int(0), "wants_otp": .bool(wantsOTP),
                    "reply_key": .string(B64U.encode(reply.encryptionPublicKey)), "keys": .array([]),
                ]))
        }
        let keys = SoftwareKeys()
        let choice = Choice(verdict: .approve, ttl: 900, otp: "482913")
        let asked = try Decide.signedDecision(for: try request(wantsOTP: true), deviceID: "d", choice: choice, now: 5, keys: keys)
        let sealed = asked["decision"]!["otp"]!
        let box = SealedBox(epk: sealed["epk"]!.stringValue!, ct: sealed["ct"]!.stringValue!)
        XCTAssertEqual(try Sealed.open(box, info: try Sealed.otpInfo(requestID: "req_1"), keys: reply), Data("482913".utf8))
        XCTAssertEqual(asked["decision"]!["scope"]!.stringValue, "once", "policy allowed no timed grant")
        let spaced = try Decide.signedDecision(
            for: try request(wantsOTP: true), deviceID: "d", choice: Choice(verdict: .approve, otp: " 482 913\n"), now: 5, keys: keys)
        let code = SealedBox(
            epk: spaced["decision"]!["otp"]!["epk"]!.stringValue!, ct: spaced["decision"]!["otp"]!["ct"]!.stringValue!)
        XCTAssertEqual(try Sealed.open(code, info: try Sealed.otpInfo(requestID: "req_1"), keys: reply), Data("482913".utf8))
        let unasked = try Decide.signedDecision(for: try request(wantsOTP: false), deviceID: "d", choice: choice, now: 5, keys: keys)
        XCTAssertEqual(unasked["decision"]!["otp"], .null)
    }
}

extension CoreTests {
    func testGrantChoicesRespectPolicy() {
        XCTAssertEqual(Decide.grantChoices(maxTTL: 0).count, 0)
        XCTAssertEqual(Decide.grantChoices(maxTTL: 3600).map(\.ttl), [900, 3600])
    }

    // MARK: Starting a pairing from the app

    func testInstalledConfigIsBelievedOnlyWhenRootOwnsIt() throws {
        let config = Data(#"{"service_user": "_agentauth", "binary": "/opt/agent-auth/bin/agent-auth", "port": 19876}"#.utf8)
        let broker = try LocalBroker.fromInstalledConfig(
            config, ownerUID: 0, permissions: 0o644, directoryOwnerUID: 0, directoryPermissions: 0o755)
        XCTAssertEqual(broker, .separateUser(serviceUser: "_agentauth", binary: "/opt/agent-auth/bin/agent-auth"))
        XCTAssertTrue(broker.needsAdministrator)

        // Written by, or writable by, anyone but root: it names a program run with an administrator's rights.
        for (owner, mode, dirOwner, dirMode): (UInt32, UInt16, UInt32, UInt16) in [
            (501, 0o644, 0, 0o755), (0, 0o664, 0, 0o755), (0, 0o646, 0, 0o755), (0, 0o644, 501, 0o755),
            (0, 0o644, 0, 0o775),
        ] {
            XCTAssertThrowsError(
                try LocalBroker.fromInstalledConfig(
                    config, ownerUID: owner, permissions: mode, directoryOwnerUID: dirOwner, directoryPermissions: dirMode)
            ) { XCTAssertEqual($0 as? LocalBroker.Problem, .untrustedConfig) }
        }
    }

    func testNothingButPlainNamesReachesACommandLine() throws {
        for bad in [
            #"{"service_user": "_agentauth; rm -rf /", "binary": "/opt/agent-auth/bin/agent-auth"}"#,
            #"{"service_user": "_agentauth", "binary": "/opt/a\" & do shell script \"id"}"#,
            #"{"service_user": "_agentauth", "binary": "relative/agent-auth"}"#,
            #"{"service_user": "-u", "binary": "/opt/agent-auth/bin/agent-auth"}"#,
            #"{"service_user": "a/b", "binary": "/opt/agent-auth/bin/agent-auth"}"#,
            #"{"service_user": "_agentauth", "binary": "/opt/../tmp/agent-auth"}"#,
            #"{"service_user": "_agentauth", "binary": "/opt/agent auth/bin/agent-auth"}"#,
        ] {
            XCTAssertThrowsError(
                try LocalBroker.fromInstalledConfig(
                    Data(bad.utf8), ownerUID: 0, permissions: 0o644, directoryOwnerUID: 0, directoryPermissions: 0o755),
                bad
            ) { XCTAssertEqual($0 as? LocalBroker.Problem, .unsafeValue) }
        }
        XCTAssertThrowsError(
            try LocalBroker.fromInstalledConfig(
                Data("{}".utf8), ownerUID: 0, permissions: 0o644, directoryOwnerUID: 0, directoryPermissions: 0o755)
        ) { XCTAssertEqual($0 as? LocalBroker.Problem, .damagedConfig) }
    }

    func testTheCommandIsTheOneAPersonWouldType() {
        let separate = LocalBroker.separateUser(serviceUser: "_agentauth", binary: "/opt/agent-auth/bin/agent-auth").command
        XCTAssertEqual(separate.executable, "/usr/bin/osascript")
        XCTAssertEqual(separate.arguments.first, "-e")
        XCTAssertTrue(
            separate.arguments[1].hasPrefix(
                "do shell script \"/usr/bin/sudo -H -u _agentauth /opt/agent-auth/bin/agent-auth pair --start\""))
        XCTAssertTrue(separate.arguments[1].hasSuffix("with administrator privileges"))

        let same = LocalBroker.sameUser(binary: "/Users/me/.local/bin/agent-auth")
        XCTAssertFalse(same.needsAdministrator)
        XCTAssertEqual(same.command.executable, "/Users/me/.local/bin/agent-auth")
        XCTAssertEqual(same.command.arguments, ["pair", "--start"])
    }

    func testOnlyARealPairingLinkIsTakenFromTheOutput() throws {
        let body = JSON.object([
            "v": .int(2), "relay": .string("https://mini.tail0.ts.net:8443"), "mailbox": .string("mbx_1"),
            "device_token": .string("rd_1"), "broker_id": .string("brk_1"), "broker_pub": .string("pk"),
            "secret": .string("c2VjcmV0"), "broker_machine": .string("abc"),
        ])
        let link = "agentauth://pair#" + B64U.encode(try body.canonicalData())
        XCTAssertEqual(LocalBroker.link(inOutput: "This runs as _agentauth\n" + link + "\n"), link)
        XCTAssertNil(LocalBroker.link(inOutput: "No relay is installed on this computer, and none was named.\n"))
        XCTAssertNil(LocalBroker.link(inOutput: "agentauth://pair#not-a-link\n"))
        XCTAssertNil(LocalBroker.link(inOutput: ""))
    }
}
