import ApproverCore
import Combine
import Foundation

/// Seeing and changing a paired agent-auth from this Mac: the admin API
/// (protocol/ADMIN.md) behind the Manage tab.
///
/// Two kinds of call:
///   * Reads (status, vault labels, policy, devices, activity) are signed by a
///     read session: one Touch ID delegates a key that lives in this app's
///     memory for at most 15 minutes and can only read.
///   * Every change is signed by this Mac's Secure Enclave key on that very
///     call, so each one needs Touch ID, with the change named in the prompt.
/// Nothing here can reveal a secret: the broker never sends one back.
@MainActor
final class ControlModel: ObservableObject {
    enum Section: String, CaseIterable, Identifiable {
        case overview, vault, sites, devices, activity, chrome
        var id: String { rawValue }
        var title: String {
            switch self {
            case .overview: return "Overview"
            case .vault: return "Vault"
            case .sites: return "Sites"
            case .devices: return "Devices"
            case .activity: return "Activity"
            case .chrome: return "Chrome"
            }
        }
        var symbol: String {
            switch self {
            case .overview: return "gauge"
            case .vault: return "key"
            case .sites: return "globe"
            case .devices: return "iphone.and.arrow.forward"
            case .activity: return "list.bullet.rectangle"
            case .chrome: return "puzzlepiece.extension"
            }
        }
    }

    let app: AppModel

    @Published var section: Section = .overview
    @Published var pairingID: String? {
        didSet { if pairingID != oldValue { forget() } }
    }
    /// The export being imported. Here and not in the card, so looking at another tab does not lose it.
    let importer = ImportModel()

    /// Sections whose data has arrived. Until then a list says so, instead of claiming to be empty.
    @Published private(set) var loaded: Set<Section> = []
    @Published var status: JSON?
    @Published var health: JSON?
    @Published var accounts: [JSON] = []
    /// Sites whose default login the agent chose (vault.defaults).
    @Published var agentDefaults: [JSON] = []
    @Published var policy: JSON?
    /// Sites with something stored, whether or not they have rules of their own.
    @Published var storedSites: [String] = []
    @Published var devices: [JSON] = []
    @Published var grants: [JSON] = []
    @Published var agentSessions: [JSON] = []
    @Published var waiting: [JSON] = []
    @Published var handoffs: [String] = []
    @Published var audit: [JSON] = []
    @Published var auditNext: Int64?
    @Published var auditEvent = ""
    @Published var auditOrigin = ""
    @Published var auditCheck: String?
    @Published var chrome: JSON?
    @Published var doctor = ""

    @Published var message = "" {
        didSet { if !message.isEmpty, message != oldValue { app.onNotice(message) } }
    }
    /// Steps running now. Several can overlap; the window is busy until the last ends.
    @Published private var running = 0
    var busy: Bool { running > 0 }

    /// The computer everything above came from.
    private var shownPairing: String?
    private var loads = 0

    init(app: AppModel) {
        self.app = app
        app.onPairingsChanged = { [weak self] in self?.pairingsChanged() }
    }

    private func pairingsChanged() {
        objectWillChange.send()
        if let shownPairing, !pairings.contains(where: { $0.id == shownPairing }) { forget() }
    }

    /// Drops everything one computer said, before another is shown. Its list
    /// under another's name would send a Remove to the wrong vault.
    private func forget() {
        loads += 1
        shownPairing = nil
        loaded = []
        status = nil
        health = nil
        accounts = []
        agentDefaults = []
        policy = nil
        storedSites = []
        devices = []
        grants = []
        agentSessions = []
        waiting = []
        handoffs = []
        audit = []
        auditNext = nil
        auditCheck = nil
        chrome = nil
        message = ""
        importer.reset()
    }

    var pairings: [Pairing] { app.settings.pairings }

    var pairing: Pairing? {
        pairings.first { $0.id == pairingID } ?? pairings.first
    }

    /// Whether this Mac may loosen rules on the computer shown. True until the
    /// computer says otherwise: an older one never says, and it is the one that decides.
    var mayLoosen: Bool {
        guard let pairing else { return false }
        switch app.standings[pairing.id] {
        case .approver, .waiting: return false
        default: return true
        }
    }

    var ownerName: String {
        devices.first { $0["is_owner"]?.boolValue == true }?["name"]?.stringValue ?? "the first approver paired with that computer"
    }

    /// Said wherever a control is switched off because this Mac is not the owner.
    var ownerOnly: String { "Only the owner (\(ownerName)) can do this. This Mac can still make rules stricter, lock, and revoke." }

    // MARK: Calls

    /// A read, signed by the read session (opening one first, with Touch ID, if needed).
    func read(_ op: String, _ args: [String: JSON] = [:]) async throws -> JSON {
        guard let pairing else { throw Admin.Problem.badInput("pair this Mac with a computer first") }
        let client = try app.client(for: pairing)
        do {
            let answer = try await client.read(op, args)
            await app.learn(from: client, about: pairing)
            return answer
        } catch Admin.Problem.refused(code: "not_confirmed", let text) {
            app.note(.waiting, for: pairing)
            throw Admin.Problem.refused(code: "not_confirmed", message: text)
        }
    }

    /// A change: signed by the device key on this very call, after Touch ID.
    /// `reason` is shown in the system's fingerprint prompt and must name the change.
    @discardableResult
    func write(_ op: String, _ args: [String: JSON] = [:], secrets: [String: Data] = [:], reason: String) async throws -> JSON {
        guard let pairing else { throw Admin.Problem.badInput("pair this Mac with a computer first") }
        let client = try app.client(for: pairing)
        do {
            let answer = try await client.write(op, args, secrets: secrets, reason: reason)
            await app.learn(from: client, about: pairing)
            objectWillChange.send()
            return answer
        } catch {
            await app.learn(from: client, about: pairing)
            objectWillChange.send()
            throw error
        }
    }

    /// Runs a step, turning failures into the line at the bottom of the window.
    func run(_ what: String, _ step: @escaping @MainActor () async throws -> Void) {
        running += 1
        Task {
            defer { running -= 1 }
            do {
                try await step()
            } catch is KeyUseCancelled {
                message = "Cancelled. \(what)."
            } catch {
                message = "\(what): \(Wording.sentence(AppModel.describe(error)))"
            }
        }
    }

    // MARK: Loading each section

    /// Loads the section on screen. `keeping`: leave the line at the bottom, which says what a change just did.
    func refresh(keeping: Bool = false) {
        guard let pairing else { return }
        let section = self.section
        if shownPairing != pairing.id { forget() }
        shownPairing = pairing.id
        loads += 1
        let mine = loads
        run("Could not load \(section.title)") { [self] in
            if !keeping { message = "" }
            switch section {
            case .overview:
                let status = try await read("status.get")
                guard isCurrent(mine) else { return }
                self.status = status
                loaded.insert(section)
                // A computer from before this op still shows everything else.
                let health = try? await read("status.health")
                guard isCurrent(mine) else { return }
                self.health = health
            case .vault:
                let accounts = try await Paged.accounts { try await self.read("vault.list", $0) }
                guard isCurrent(mine) else { return }
                self.accounts = accounts
                // Only a computer that can change a default says which login is one.
                guard accounts.contains(where: { $0["default"] != nil }) else {
                    agentDefaults = []
                    break
                }
                let defaults = try await read("vault.defaults")["defaults"]?.arrayValue ?? []
                guard isCurrent(mine) else { return }
                agentDefaults = defaults.filter { $0["by"]?.stringValue == "agent" }
            case .sites:
                // Only sites with rules of their own: all of them together do
                // not fit through a relay once a few hundred logins are stored.
                let policy = try await read("policy.get", ["custom_only": .bool(true)])
                let stored = try await Paged.accounts(brief: true, limit: 400) { try await self.read("vault.list", $0) }
                guard isCurrent(mine) else { return }
                self.policy = policy
                storedSites = Set(stored.compactMap { $0["origin"]?.stringValue }).sorted()
            case .devices:
                let devices = try await read("devices.list")["devices"]?.arrayValue ?? []
                guard isCurrent(mine) else { return }
                self.devices = devices
            case .activity:
                let pending = try await read("requests.pending")
                let sessions = try await read("sessions.list")["sessions"]?.arrayValue ?? []
                let grants = try await read("grants.list")["grants"]?.arrayValue ?? []
                guard isCurrent(mine) else { return }
                waiting = pending["approvals"]?.arrayValue ?? []
                handoffs = (pending["handoffs"]?.arrayValue ?? []).compactMap(\.stringValue)
                agentSessions = sessions
                self.grants = grants
                try await loadAudit(reset: true)
            case .chrome:
                let chrome = try await read("chrome.status")
                guard isCurrent(mine) else { return }
                self.chrome = chrome
            }
            if isCurrent(mine) { loaded.insert(section) }
        }
    }

    /// An answer that arrives after another section or computer was chosen is dropped.
    private func isCurrent(_ load: Int) -> Bool { load == loads }

    func loadAudit(reset: Bool) async throws {
        var args: [String: JSON] = ["limit": .int(100)]
        if !auditEvent.isEmpty { args["event_prefix"] = .string(auditEvent) }
        if !auditOrigin.isEmpty { args["origin"] = .string(auditOrigin) }
        if !reset, let next = auditNext { args["before"] = .int(next) }
        let mine = loads
        let page = try await read("audit.page", args)
        guard isCurrent(mine) else { return }
        let entries = page["entries"]?.arrayValue ?? []
        audit = reset ? entries : audit + entries
        auditNext = page["more"]?.boolValue == true ? entries.last?["index"]?.intValue : nil
    }

    // MARK: Overview

    func lock(hours: Int) {
        run("Not locked") { [self] in
            try await write("security.lockout", ["hours": .int(Int64(hours))], reason: "stop the agent from signing in anywhere for \(hours) \(hours == 1 ? "hour" : "hours")")
            message = "Locked. The agent cannot sign in or browse until the time is up."
            refresh(keeping: true)
        }
    }

    func unlock() {
        run("Still locked") { [self] in
            try await write("security.unlock", reason: "let the agent ask for sign-ins again")
            message = "Unlocked."
            refresh(keeping: true)
        }
    }

    func runDoctor() {
        run("Doctor did not run") { [self] in
            doctor = try await LocalInstall.doctor()
        }
    }

    // MARK: Vault

    /// `stored` runs once the computer has it. Until then the form keeps what
    /// was typed: a cancelled Touch ID must not cost the person a password.
    func saveLogin(url: String, label: String, username: String, password: String, totp: String, stored: @escaping @MainActor () -> Void) {
        guard let origin = SiteAddress.origin(from: url) else {
            message = "That is not a site address. Enter one such as https://github.com."
            return
        }
        var secrets: [String: Data] = [:]
        if !password.isEmpty {
            guard !username.isEmpty else {
                message = "A username is needed with the password."
                return
            }
            guard let login = try? JSON.object(["username": .string(username), "password": .string(password)]).canonicalData()
            else { return }
            secrets["login"] = login
        }
        if !totp.isEmpty { secrets["totp"] = Data(totp.utf8) }
        guard !secrets.isEmpty else {
            message = "Nothing to store: enter a password, an authenticator seed, or both."
            return
        }
        let label = label.isEmpty ? "default" : label
        run("Not stored") { [self] in
            let out = try await write(
                "vault.put", ["origin": .string(origin), "label": .string(label)], secrets: secrets,
                reason: "store a login for \(origin) [\(label)] in agent-auth")
            stored()
            let kinds = (out["stored"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: " and ")
            message = "Stored \(kinds) for \(out["origin"]?.stringValue ?? origin). Only your approvers can unlock it."
            refresh(keeping: true)
        }
    }

    /// `label` nil: the site has no default again.
    func setDefault(origin: String, label: String?) {
        run("Default not changed") { [self] in
            try await write(
                "vault.set_default", ["origin": .string(origin), "label": label.map(JSON.string) ?? .null],
                reason: label.map { "use \($0) by default on \(origin)" } ?? "use no login by default on \(origin)")
            message = label.map { "\(origin) now uses \($0) by default." } ?? "\(origin) has no default login now."
            refresh(keeping: true)
        }
    }

    func removeFromVault(origin: String, label: String, kind: String?) {
        var args: [String: JSON] = ["origin": .string(origin), "label": .string(label)]
        if let kind { args["kind"] = .string(kind) }
        let what = kind.map { "the \($0) for" } ?? "everything stored for"
        run("Not removed") { [self] in
            let out = try await write("vault.remove", args, reason: "delete \(what) \(origin) [\(label)] from agent-auth")
            message = "Removed \(out["removed"]?.intValue ?? 0) item(s)."
            refresh(keeping: true)
        }
    }

    // MARK: Sites

    func saveSite(_ origin: String?, set: [String: JSON], unset: [String]) {
        let target = origin ?? "every site (defaults)"
        run("Not saved") { [self] in
            if let origin {
                try await write(
                    "policy.set_site",
                    ["origin": .string(origin), "set": .object(set), "unset": .array(unset.map(JSON.string))],
                    reason: "change agent-auth's rules for \(origin)")
            } else {
                try await write(
                    "policy.set_default", ["set": .object(set), "unset": .array(unset.map(JSON.string))],
                    reason: "change agent-auth's default rules")
            }
            message = "Saved the rules for \(target)."
            refresh(keeping: true)
        }
    }

    func resetSite(_ origin: String) {
        run("Not reset") { [self] in
            try await write("policy.remove_site", ["origin": .string(origin)], reason: "return \(origin) to agent-auth's default rules")
            message = "\(origin) follows the defaults again."
            refresh(keeping: true)
        }
    }

    func setBlocked(_ origin: String, _ blocked: Bool) {
        run("Not changed") { [self] in
            if blocked {
                try await write("policy.block_add", ["origin": .string(origin)], reason: "never let the agent ask for \(origin)")
            } else {
                try await write("policy.block_remove", ["origin": .string(origin)], reason: "let the agent ask for \(origin) again")
            }
            message = blocked ? "Blocked \(origin)." : "The agent may ask for \(origin) again."
            refresh(keeping: true)
        }
    }

    // MARK: Devices

    func rename(_ deviceID: String, to name: String) {
        run("Not renamed") { [self] in
            try await write("devices.rename", ["device_id": .string(deviceID), "name": .string(name)], reason: "rename an approver to \(name)")
            message = "Renamed to \(name)."
            refresh(keeping: true)
        }
    }

    func unpair(_ deviceID: String, name: String) {
        run("Not removed") { [self] in
            try await write("devices.unpair", ["device_id": .string(deviceID)], reason: "remove \(name) as an approver")
            message = "Removed \(name). If that device was lost, change the passwords it could unlock."
            refresh(keeping: true)
        }
    }

    func grantKeys(_ deviceID: String, name: String) {
        run("Not started") { [self] in
            try await write(
                "devices.grant_keys", ["device_id": .string(deviceID)], reason: "give \(name) the vault keys, after a phone approves")
            message = "Now open the request on a phone that already approves, and scan the code \(name) shows."
        }
    }

    /// Whether a phone that counts is there to hand the keys on. A Mac can receive them but not give them.
    func canGiveKeys(to deviceID: String) -> Bool {
        devices.contains {
            $0["kind"]?.stringValue == "phone" && $0["pending"]?.boolValue != true && $0["device_id"]?.stringValue != deviceID
        }
    }

    // MARK: Activity

    func endSession(_ name: String) {
        run("Not closed") { [self] in
            try await write("sessions.revoke", ["name": .string(name)], reason: "sign the agent's browser session \(name) out")
            message = "Signed \(name) out."
            refresh(keeping: true)
        }
    }

    func endGrants(origin: String?) {
        run("Not ended") { [self] in
            if let origin {
                try await write("grants.revoke", ["origin": .string(origin)], reason: "end the standing approvals for \(origin)")
            } else {
                try await write("grants.revoke_all", reason: "end every standing approval")
            }
            message = "Ended. The next sign-in will ask."
            refresh(keeping: true)
        }
    }

    func verifyAudit() {
        run("Could not check the log") { [self] in
            let out = try await read("audit.verify")
            let good = out["good_entries"]?.intValue ?? 0
            auditCheck = out["intact"]?.boolValue == true
                ? "Intact: all \(good) entries chain correctly."
                : "BROKEN after \(good) good entries: the log was altered or cut short."
        }
    }
}

/// What this app can learn about the agent-auth installed on this Mac without asking it anything.
enum LocalInstall {
    static let configPath = "/etc/agent-auth/client.json"

    /// The broker's settings file, believed only if root owns it and nobody else can write it.
    static func trustedConfig() -> JSON? {
        let files = FileManager.default
        guard let file = try? files.attributesOfItem(atPath: configPath),
            let directory = try? files.attributesOfItem(atPath: "/etc/agent-auth"),
            (file[.ownerAccountID] as? NSNumber)?.intValue == 0, (directory[.ownerAccountID] as? NSNumber)?.intValue == 0,
            let mode = (file[.posixPermissions] as? NSNumber)?.intValue, mode & 0o022 == 0,
            let dirMode = (directory[.posixPermissions] as? NSNumber)?.intValue, dirMode & 0o022 == 0,
            let data = files.contents(atPath: configPath)
        else { return nil }
        return try? JSON.parse(data)
    }

    static var port: Int {
        if let port = trustedConfig()?["port"]?.intValue, (1024...65535).contains(port) { return Int(port) }
        return 19876
    }

    /// The program to ask, with the same rule as pairing: only a plain absolute path from the trusted config,
    /// else a same-user install in the usual places.
    static var binary: String? {
        if let path = trustedConfig()?["binary"]?.stringValue, path.hasPrefix("/"), !path.contains(".."), LocalBroker.isPlain(path) {
            return path
        }
        let candidates = [NSHomeDirectory() + "/.local/bin/agent-auth", "/opt/homebrew/bin/agent-auth", "/usr/local/bin/agent-auth"]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// `agent-auth doctor`, run as the login user: the check of what an agent running as you could reach.
    static func doctor() async throws -> String {
        guard let binary else { throw Admin.Problem.badInput("agent-auth is not installed on this Mac") }
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: binary)
                process.arguments = ["doctor"]
                process.currentDirectoryURL = URL(fileURLWithPath: "/")
                let output = Pipe()
                process.standardOutput = output
                process.standardError = output
                process.standardInput = FileHandle.nullDevice
                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: Admin.Problem.badInput("could not run \(binary): \(error.localizedDescription)"))
                    return
                }
                let printed = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                process.waitUntilExit()
                continuation.resume(returning: String(printed.prefix(20_000)))
            }
        }
    }
}
