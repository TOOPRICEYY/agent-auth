import Foundation

/// Importing a password manager's export into a paired computer's vault, from the app.
///
/// The app does not parse exports itself. It sends the file, sealed to the
/// broker's transport key, in the signed admin call `vault.import`, and the
/// broker runs the same parser and the same storing rules as
/// `agent-auth vault import` in the Terminal. Two calls, each signed after
/// Touch ID: a preview that lists sites (never usernames or secrets), then the
/// ticked sites with confirm = "import". The broker keeps the file no longer
/// than one call, so the second call sends it again.
public enum LocalImport {
    public struct Site: Equatable, Identifiable, Sendable {
        public let origin: String
        public let accounts: Int
        public let passwords: Int
        public let totps: Int
        public let passkeys: Int
        /// How many of this site's entries the vault already holds (nil if unknown).
        public let alreadyStored: Int?
        public var id: String { origin }
    }

    public struct Skipped: Equatable, Sendable {
        public let reason: String
        public let origins: [String]
        /// Entries, not sites: several can share an address or have none.
        public let count: Int
    }

    public struct Preview: Equatable, Sendable {
        public let format: String
        public let sites: [Site]
        public let skipped: [Skipped]
        public let notes: [String]
        public let hasPasskeys: Bool
    }

    public struct Imported: Equatable, Sendable {
        public let passwords: Int
        public let totps: Int
        public let passkeys: Int
        public let alreadyStored: Int
        public let sites: [String]
        /// What the file held and the vault did not get. Nil or empty from an agent-auth that does not say.
        public let notChosen: Int?
        public let leftOut: [Skipped]
        /// Logins in that computer's vault after the import.
        public let storedLogins: Int?
    }

    public enum Outcome: Equatable, Sendable {
        case preview(Preview)
        case imported(Imported)
        case needsPassword
        case failed(String)
    }

    /// Larger than any real export; the broker refuses above 20 MB anyway.
    public static let maxFileBytes = 20 * 1024 * 1024

    /// Whether an export fits in one call through the relay, which carries at
    /// most 256 KB. The file is sealed inside a sealed call, and each layer
    /// adds a third, so what fits is a good deal smaller. (Calls to an
    /// agent-auth on this same Mac do not go through the relay.)
    public static func fitsRelay(bytes: Int, sites: Int = 0) -> Bool {
        func sealed(_ n: Int) -> Int { (n + 28) * 4 / 3 + 200 }
        return sealed(sealed(bytes) + sites * 50) + 1000 <= 256 * 1024
    }

    /// `https://host[:port]` (or `http://localhost`), lower case, nothing else.
    public static func isOrigin(_ text: String) -> Bool {
        // Underscores too: the broker's origin_of accepts them (vault_internal.example).
        let pattern = #"^(https://[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*|http://(localhost|127\.0\.0\.1))(:[0-9]{1,5})?$"#
        return text.range(of: pattern, options: .regularExpression) != nil
    }

    /// Arguments of the `vault.import` call. No sites: a preview. Sites: the import, confirmed.
    public static func arguments(sites: [String]?) -> [String: JSON] {
        guard let sites else { return [:] }
        return ["sites": .array(sites.sorted().map { .string($0) }), "confirm": .string("import")]
    }

    /// The secrets of the call, each sealed to the broker's transport key by `Admin.prepare`.
    public static func secrets(export: Data, password: String?) -> [String: Data] {
        var out = ["file": export]
        if let password { out["export_password"] = Data(password.utf8) }
        return out
    }

    /// Reads the broker's answer to `vault.import`.
    public static func outcome(fromAnswer answer: JSON) -> Outcome {
        if answer["imported"]?.boolValue == true {
            guard let counts = answer["counts"], let result = Imported(counts: counts, answer: answer) else {
                return .failed("the computer's answer was incomplete")
            }
            return .imported(result)
        }
        guard let preview = answer["preview"].flatMap({ Preview($0) }) else {
            return .failed("the computer's answer was incomplete")
        }
        return .preview(preview)
    }
}

extension LocalImport.Site {
    init?(_ json: JSON) {
        guard let origin = json["origin"]?.stringValue, LocalImport.isOrigin(origin),
            let accounts = json["accounts"]?.intValue, let passwords = json["passwords"]?.intValue,
            let totps = json["totps"]?.intValue, let passkeys = json["passkeys"]?.intValue
        else { return nil }
        self.init(
            origin: origin, accounts: Int(accounts), passwords: Int(passwords), totps: Int(totps),
            passkeys: Int(passkeys), alreadyStored: json["already_stored"]?.intValue.map { Int($0) })
    }
}

extension LocalImport.Preview {
    init?(_ json: JSON) {
        guard let format = json["format"]?.stringValue, let rawSites = json["sites"]?.arrayValue else { return nil }
        let sites = rawSites.compactMap { LocalImport.Site($0) }
        guard sites.count == rawSites.count else { return nil }
        self.init(
            format: format, sites: sites, skipped: LocalImport.Skipped.list(json["skipped"]),
            notes: (json["notes"]?.arrayValue ?? []).compactMap(\.stringValue),
            hasPasskeys: json["has_passkeys"]?.boolValue ?? false)
    }
}

extension LocalImport.Skipped {
    static func list(_ json: JSON?) -> [LocalImport.Skipped] {
        (json?.arrayValue ?? []).compactMap { entry in
            guard let reason = entry["reason"]?.stringValue else { return nil }
            let origins = (entry["origins"]?.arrayValue ?? []).compactMap(\.stringValue)
            return LocalImport.Skipped(reason: reason, origins: origins, count: entry["count"]?.intValue.map { Int($0) } ?? origins.count)
        }
    }
}

extension LocalImport.Imported {
    /// `counts` as `import_store.import_entries` returns it: password, totp, passkey, skipped.
    init?(counts: JSON, answer: JSON) {
        guard let passwords = counts["password"]?.intValue, let totps = counts["totp"]?.intValue,
            let passkeys = counts["passkey"]?.intValue, let skipped = counts["skipped"]?.intValue
        else { return nil }
        self.init(
            passwords: Int(passwords), totps: Int(totps), passkeys: Int(passkeys), alreadyStored: Int(skipped),
            sites: (answer["sites"]?.arrayValue ?? []).compactMap(\.stringValue),
            notChosen: answer["not_chosen"]?.intValue.map { Int($0) }, leftOut: LocalImport.Skipped.list(answer["left_out"]),
            storedLogins: answer["stored_logins"]?.intValue.map { Int($0) })
    }
}
