import XCTest

@testable import ApproverCore

final class ImportTests: XCTestCase {
    func testOrigins() {
        XCTAssertTrue(LocalImport.isOrigin("https://github.com"))
        XCTAssertTrue(LocalImport.isOrigin("https://xn--bcher-kva.example:8443"))
        XCTAssertTrue(LocalImport.isOrigin("http://localhost:8080"))
        XCTAssertTrue(LocalImport.isOrigin("https://vault_internal.example"))
        for bad in ["http://github.com", "https://github.com/", "https://GitHub.com", "github.com", "https://", "https://-a.com"] {
            XCTAssertFalse(LocalImport.isOrigin(bad), bad)
        }
    }

    func testCallArgumentsKeepTheFileAndPasswordAsSecrets() {
        XCTAssertEqual(LocalImport.arguments(sites: nil), [:])
        XCTAssertEqual(
            LocalImport.arguments(sites: ["https://gitlab.com", "https://github.com"]),
            ["sites": .array([.string("https://github.com"), .string("https://gitlab.com")]), "confirm": .string("import")])
        let secrets = LocalImport.secrets(export: Data("a,b".utf8), password: "pw")
        XCTAssertEqual(secrets["file"], Data("a,b".utf8))
        XCTAssertEqual(secrets["export_password"], Data("pw".utf8))
        XCTAssertNil(LocalImport.secrets(export: Data(), password: nil)["export_password"])
    }

    func testReadsTheBrokersAnswers() throws {
        // As `vault.import` answers a preview (mac_ops.py, import_store.preview).
        let preview = try JSON.parse(
            #"""
            {"imported": false, "preview": {"format": "Chrome/Edge CSV", "sites": [{"origin": "https://github.com", "accounts": 1, "passwords": 1, "totps": 0, "passkeys": 0, "already_stored": 0}], "skipped": [{"reason": "not HTTPS: a secret typed there can be read in transit", "origins": ["http://insecure.example"], "count": 3}], "notes": ["CSV exports never contain passkeys"], "has_passkeys": false}}
            """#)
        guard case .preview(let p) = LocalImport.outcome(fromAnswer: preview) else { return XCTFail("not a preview") }
        XCTAssertEqual(p.sites.map(\.origin), ["https://github.com"])
        XCTAssertEqual(p.sites[0].alreadyStored, 0)
        XCTAssertEqual(p.skipped.first?.origins, ["http://insecure.example"])
        XCTAssertEqual(p.skipped.first?.count, 3)

        // ...and an import (import_store.import_entries counts).
        let done = try JSON.parse(
            #"{"imported": true, "counts": {"password": 1, "totp": 0, "passkey": 2, "skipped": 1}, "sites": ["https://gitlab.com"], "not_chosen": 4, "left_out": [{"reason": "no web address", "origins": [], "count": 2}], "stored_logins": 9}"#)
        XCTAssertEqual(
            LocalImport.outcome(fromAnswer: done),
            .imported(.init(passwords: 1, totps: 0, passkeys: 2, alreadyStored: 1, sites: ["https://gitlab.com"], notChosen: 4,
                leftOut: [.init(reason: "no web address", origins: [], count: 2)], storedLogins: 9)))

        // A site that is not a plain origin makes the whole preview unusable rather than half shown.
        let odd = try JSON.parse(
            #"{"imported": false, "preview": {"format": "x", "sites": [{"origin": "javascript:alert(1)", "accounts": 1, "passwords": 1, "totps": 0, "passkeys": 0}]}}"#)
        if case .failed = LocalImport.outcome(fromAnswer: odd) {} else { XCTFail("odd origin accepted") }
    }
}
