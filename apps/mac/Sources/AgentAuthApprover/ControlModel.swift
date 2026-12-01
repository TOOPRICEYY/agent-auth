import ApproverCore
import CryptoKit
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
    @Published var pairingID: String?

    @Published var status: JSON?
    @Published var health: JSON?
    @Published var accounts: [JSON] = []
    @Published var policy: JSON?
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
    @Published var pairingLink: String?

    @Published var message = ""
    @Published var busy = false

    private var readSessions: [String: Admin.ReadSession] = [:]
    private var transportKeys: [String: String] = [:]

    init(app: AppModel) {
        self.app = app
    }

    var pairings: [Pairing] { app.settings.pairings }

    var pairing: Pairing? {
        pairings.first { $0.id == pairingID } ?? pairings.first
    }

    private func makeTransport(for pairing: Pairing) throws -> AdminTransport {
        if pairing.isThisMac { return LocalAdminTransport(port: LocalInstall.port) }
        guard let relay = RelayClient(relay: pairing.relay, mailbox: pairing.mailbox, token: pairing.deviceToken) else {
            throw Admin.Problem.badInput("the pairing has a relay address this app will not use")
        }
        return RelayAdminTransport(relay: relay)
    }

    private static var now: Int64 { Int64(Date().timeIntervalSince1970) }

    // MARK: Calls

    /// A read, signed by the read session (opening one first, with Touch ID, if needed).
    func read(_ op: String, _ args: [String: JSON] = [:]) async throws -> JSON {
        guard let pairing, let identity = app.identity else { throw Admin.Problem.badInput("pair this Mac with a computer first") }
        for attempt in 0..<2 {
            let session: Admin.ReadSession
            if let held = readSessions[pairing.id], held.isUsable(now: Self.now) {
                session = held
            } else {
                session = try await openSession(pairing)
            }
            let call = try Admin.prepare(
                op: op, args: args, brokerID: pairing.brokerID, deviceID: identity.deviceID,
                transportKey: session.transportKey, signer: session.signer, now: Self.now)
            let answer = try await makeTransport(for: pairing).send(call.envelope, callID: call.id)
            do {
                return try Admin.open(answer, for: call, brokerID: pairing.brokerID, brokerPublicKey: pairing.brokerPublicKey)
            } catch Admin.Problem.refused(let code, _) where attempt == 0 && ["session_expired", "bad_payload"].contains(code) {
                // The broker restarted (sessions live in its memory) or has a new transport key.
                readSessions[pairing.id] = nil
                transportKeys[pairing.id] = nil
                continue
            }
        }
        throw Admin.Problem.unreadable
    }

    private func openSession(_ pairing: Pairing) async throws -> Admin.ReadSession {
        guard let identity = app.identity else { throw Admin.Problem.badInput("this Mac has no identity yet") }
        let readKey = Admin.newReadKey()
        let raw = readKey.rawRepresentation
        let transport = try makeTransport(for: pairing)
        let deviceID = identity.deviceID
        let session = try await app.withKeys(reason: "show agent-auth's settings on this Mac for 15 minutes") { unlocked in
            let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
            return try await ControlModel.openSession(
                with: unlocked, readKey: key, pairing: pairing, deviceID: deviceID, transport: transport)
        }
        readSessions[pairing.id] = session
        transportKeys[pairing.id] = session.transportKey
        return session
    }

    nonisolated private static func openSession(
        with unlocked: UnlockedKeys, readKey: P256.Signing.PrivateKey, pairing: Pairing, deviceID: String, transport: AdminTransport
    ) async throws -> Admin.ReadSession {
        let call = try Admin.prepare(
            op: "session.open",
            args: ["read_key": .string(B64U.encode(readKey.publicKey.x963Representation)), "ttl_s": .int(900)],
            brokerID: pairing.brokerID, deviceID: deviceID, transportKey: nil, signer: .device(unlocked),
            now: Int64(Date().timeIntervalSince1970))
        let answer = try await transport.send(call.envelope, callID: call.id)
        let data = try Admin.open(answer, for: call, brokerID: pairing.brokerID, brokerPublicKey: pairing.brokerPublicKey)
        return try Admin.session(from: data, key: readKey)
    }

    /// A change: signed by the device key on this very call, after Touch ID.
    /// `reason` is shown in the system's fingerprint prompt and must name the change.
    @discardableResult
    func write(_ op: String, _ args: [String: JSON] = [:], secrets: [String: Data] = [:], reason: String) async throws -> JSON {
        guard let pairing, let identity = app.identity else { throw Admin.Problem.badInput("pair this Mac with a computer first") }
        let transport = try makeTransport(for: pairing)
        let deviceID = identity.deviceID
        let known = transportKeys[pairing.id]
        let freshRead = Admin.newReadKey().rawRepresentation
        let (data, session) = try await app.withKeys(reason: reason) { unlocked -> (JSON, Admin.ReadSession?) in
            var opened: Admin.ReadSession?
            var transportKey = known
            if transportKey == nil {
                // Learn the transport key with the same touch, from an answer the pinned broker key signed.
                let key = try P256.Signing.PrivateKey(rawRepresentation: freshRead)
                let session = try await ControlModel.openSession(
                    with: unlocked, readKey: key, pairing: pairing, deviceID: deviceID, transport: transport)
                opened = session
                transportKey = session.transportKey
            }
            let call = try Admin.prepare(
                op: op, args: args, secrets: secrets, brokerID: pairing.brokerID, deviceID: deviceID,
                transportKey: transportKey, signer: .device(unlocked), now: Int64(Date().timeIntervalSince1970))
            let answer = try await transport.send(call.envelope, callID: call.id)
            return (try Admin.open(answer, for: call, brokerID: pairing.brokerID, brokerPublicKey: pairing.brokerPublicKey), opened)
        }
        if let session {
            readSessions[pairing.id] = session
            transportKeys[pairing.id] = session.transportKey
        }
        return data
    }

    /// Runs a step, turning failures into the line at the bottom of the window.
    func run(_ what: String, _ step: @escaping @MainActor () async throws -> Void) {
        Task {
            busy = true
            defer { busy = false }
            do {
                try await step()
            } catch is KeyUseCancelled {
                message = "Cancelled. Nothing was changed."
            } catch {
                message = "\(what): \(Self.describe(error))"
            }
        }
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case let problem as Admin.Problem:
            switch problem {
            case .notFromBroker: return "the answer was not signed by the paired computer, so it was ignored"
            case .unreadable: return "the answer could not be read"
            case .refused(_, let text): return text
            case .badInput(let text): return text
            }
        case let failure as AdminTransportFailure:
            if !failure.detail.isEmpty { return failure.detail }
            return failure.status == 0 ? "the computer could not be reached" : "the computer answered \(failure.status)"
        default:
            return error.localizedDescription
        }
    }

    // MARK: Loading each section

    func refresh() {
        let section = self.section
        run("Could not load \(section.title)") { [self] in
            message = ""
            switch section {
            case .overview:
                status = try await read("status.get")
                health = try await read("status.health")
            case .vault:
                accounts = try await read("vault.list")["accounts"]?.arrayValue ?? []
            case .sites:
                policy = try await read("policy.get")
            case .devices:
                devices = try await read("devices.list")["devices"]?.arrayValue ?? []
            case .activity:
                let pending = try await read("requests.pending")
                waiting = pending["approvals"]?.arrayValue ?? []
                handoffs = (pending["handoffs"]?.arrayValue ?? []).compactMap(\.stringValue)
                agentSessions = try await read("sessions.list")["sessions"]?.arrayValue ?? []
                grants = try await read("grants.list")["grants"]?.arrayValue ?? []
                try await loadAudit(reset: true)
            case .chrome:
                chrome = try await read("chrome.status")
            }
        }
    }

    func loadAudit(reset: Bool) async throws {
        var args: [String: JSON] = ["limit": .int(100)]
        if !auditEvent.isEmpty { args["event_prefix"] = .string(auditEvent) }
        if !auditOrigin.isEmpty { args["origin"] = .string(auditOrigin) }
        if !reset, let next = auditNext { args["before"] = .int(next) }
        let page = try await read("audit.page", args)
        let entries = page["entries"]?.arrayValue ?? []
        audit = reset ? entries : audit + entries
        auditNext = page["more"]?.boolValue == true ? entries.last?["index"]?.intValue : nil
    }

    // MARK: Overview

    func lock(hours: Int) {
        run("Not locked") { [self] in
            try await write("security.lockout", ["hours": .int(Int64(hours))], reason: "stop the agent from signing in anywhere for \(hours) hours")
            refresh()
        }
    }

    func unlock() {
        run("Still locked") { [self] in
            try await write("security.unlock", reason: "let the agent ask for sign-ins again")
            refresh()
        }
    }

    func runDoctor() {
        run("Doctor did not run") { [self] in
            doctor = try await LocalInstall.doctor()
        }
    }

    // MARK: Vault

    func saveLogin(url: String, label: String, username: String, password: String, totp: String) {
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
                "vault.put", ["origin": .string(url), "label": .string(label)], secrets: secrets,
                reason: "store a login for \(url) [\(label)] in agent-auth")
            let kinds = (out["stored"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: " and ")
            message = "Stored \(kinds) for \(out["origin"]?.stringValue ?? url). Only your approvers can unlock it."
            refresh()
        }
    }

    func removeFromVault(origin: String, label: String, kind: String?) {
        var args: [String: JSON] = ["origin": .string(origin), "label": .string(label)]
        if let kind { args["kind"] = .string(kind) }
        let what = kind.map { "the \($0) for" } ?? "everything stored for"
        run("Not removed") { [self] in
            let out = try await write("vault.remove", args, reason: "delete \(what) \(origin) [\(label)] from agent-auth")
            message = "Removed \(out["removed"]?.intValue ?? 0) item(s)."
            refresh()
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
            refresh()
        }
    }

    func resetSite(_ origin: String) {
        run("Not reset") { [self] in
            try await write("policy.remove_site", ["origin": .string(origin)], reason: "return \(origin) to agent-auth's default rules")
            refresh()
        }
    }

    func setBlocked(_ origin: String, _ blocked: Bool) {
        run("Not changed") { [self] in
            if blocked {
                try await write("policy.block_add", ["origin": .string(origin)], reason: "never let the agent ask for \(origin)")
            } else {
                try await write("policy.block_remove", ["origin": .string(origin)], reason: "let the agent ask for \(origin) again")
            }
            refresh()
        }
    }

    // MARK: Devices

    func rename(_ deviceID: String, to name: String) {
        run("Not renamed") { [self] in
            try await write("devices.rename", ["device_id": .string(deviceID), "name": .string(name)], reason: "rename an approver to \(name)")
            refresh()
        }
    }

    func unpair(_ deviceID: String, name: String) {
        run("Not removed") { [self] in
            try await write("devices.unpair", ["device_id": .string(deviceID)], reason: "remove \(name) as an approver")
            refresh()
        }
    }

    func grantKeys(_ deviceID: String, name: String) {
        run("Not started") { [self] in
            let out = try await write(
                "devices.grant_keys", ["device_id": .string(deviceID)], reason: "give \(name) the vault keys, after a phone approves")
            message = out["detail"]?.stringValue ?? "Started."
        }
    }

    func startPairing() {
        run("Pairing did not start") { [self] in
            let out = try await write("devices.pair_start", reason: "start pairing a new approver with agent-auth")
            pairingLink = out["link"]?.stringValue
        }
    }

    // MARK: Activity

    func endSession(_ name: String) {
        run("Not closed") { [self] in
            try await write("sessions.revoke", ["name": .string(name)], reason: "sign the agent's browser session \(name) out")
            refresh()
        }
    }

    func endGrants(origin: String?) {
        run("Not ended") { [self] in
            if let origin {
                try await write("grants.revoke", ["origin": .string(origin)], reason: "end the standing approvals for \(origin)")
            } else {
                try await write("grants.revoke_all", reason: "end every standing approval")
            }
            refresh()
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
        if let path = trustedConfig()?["binary"]?.stringValue, path.hasPrefix("/"), !path.contains(".."),
            path.allSatisfy({ $0.isLetter || $0.isNumber || "_./-".contains($0) })
        {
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
