import AppKit
import ApproverCore
import Combine
import CryptoKit
import Foundation

/// A verified request waiting for an answer, with the computer it came from.
struct PendingRequest: Identifiable, Equatable {
    let pairing: Pairing
    let request: ApprovalRequest

    var id: String { pairing.id + "/" + request.id }
}

@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable {
        case needsKeys
        case ready
        /// Something this app cannot safely work around; shown, with no way to approve.
        case broken(String)
    }

    @Published var phase: Phase = .needsKeys
    @Published var keys: EnclaveKeys?
    @Published var identity: Identity?
    @Published var settings = ApproverSettings()
    @Published var pending: [PendingRequest] = []
    /// The tab the window shows: 0 is Requests. Set when a request arrives, so it is what the window opens on.
    @Published var tab = 0
    /// Envelopes that failed verification. A number only: their contents are never shown.
    @Published var dropped = 0
    @Published var unreachable = 0
    @Published var notice = ""
    @Published var busy = false
    /// A pairing started from this app, shown as a code for a phone to scan.
    /// It holds the pairing secret: kept in memory only, and dropped after five minutes.
    @Published var pairingLink: String?
    private var pairingLinkExpiry: Task<Void, Never>?

    /// Called when a request arrives, so the window can come to the front.
    var onNewRequest: () -> Void = {}
    /// Called when a Touch ID or password prompt has closed, approved or cancelled, to bring the window back.
    var onAuthenticationEnded: () -> Void = {}

    private var answered: Set<String> = []
    private var countedDrops: Set<String> = []
    private var poller: Task<Void, Never>?

    func start() {
        do {
            guard let keys = try EnclaveKeys.load(), let identity = Identity.load() else {
                phase = .needsKeys
                return
            }
            adopt(keys, identity)
        } catch {
            phase = .broken(
                "This Mac's approver keys could not be loaded. They may have been made on another Mac or "
                    + "invalidated by a fingerprint change. (\(error.localizedDescription))")
        }
    }

    private func adopt(_ keys: EnclaveKeys, _ identity: Identity) {
        self.keys = keys
        self.identity = identity
        switch SettingsStore.load(signingPublicKey: keys.signingPublicKey) {
        case .fresh:
            settings = ApproverSettings()
            phase = .ready
        case .ok(let loaded):
            settings = loaded
            phase = .ready
        case .tampered:
            phase = .broken(
                "The list of paired computers was changed without Touch ID, or replaced with an older copy. "
                    + "Nothing can be approved until you reset pairing below and pair again.")
        }
        if phase == .ready { startPolling() }
    }

    func createKeys() {
        do {
            let keys = try EnclaveKeys.load() ?? EnclaveKeys.create()
            let identity = try Identity.load() ?? Identity.create()
            adopt(keys, identity)
        } catch EnclaveKeys.Problem.noSecureEnclave {
            phase = .broken("This Mac has no Secure Enclave, so it cannot hold approver keys safely. Use a phone instead.")
        } catch {
            notice = "Could not create keys: \(error.localizedDescription)"
        }
    }

    var device: PairingDevice? {
        guard let keys, let identity else { return nil }
        return PairingDevice(
            deviceID: identity.deviceID, name: identity.name, publicKey: keys.signingPublicKey,
            encPublicKey: keys.encryptionPublicKey, machineID: Platform.machineID)
    }

    // MARK: Changes that need a fingerprint

    /// Runs `work` with the keys unlocked, off the main thread (the system
    /// prompt blocks while it waits for a finger), then drops the authentication.
    func withKeys<T: Sendable>(reason: String, _ work: @escaping @Sendable (EnclaveKeys.Unlocked) async throws -> T)
        async throws -> T
    {
        guard let keys else { throw EnclaveKeys.Problem.missing }
        // The system's Touch ID or password prompt takes the focus, and when it
        // closes macOS gives it to the app that was in front before. This is a
        // menu bar app with no Dock icon, so its window would seem to vanish.
        defer { onAuthenticationEnded() }
        return try await Task.detached {
            let unlocked = try keys.unlock(reason: reason)
            defer { unlocked.lock() }
            return try await work(unlocked)
        }.value
    }

    private func saveSettings(_ changed: ApproverSettings, reason: String, before: @escaping @Sendable (EnclaveKeys.Unlocked) async throws -> Void = { _ in })
        async -> Bool
    {
        var next = changed
        next.revision = settings.revision + 1
        let toSave = next
        busy = true
        defer { busy = false }
        do {
            try await withKeys(reason: reason) { unlocked in
                // Sign first. That is the fingerprint check, and it must come
                // before anything leaves this Mac: if the person cancels, the
                // computer must not have heard from us at all.
                let signed = try SettingsStore.sign(toSave, keys: unlocked)
                try await before(unlocked)
                try SettingsStore.write(signed, revision: toSave.revision)
            }
            settings = toSave
            return true
        } catch is KeyUseCancelled {
            notice = "Cancelled. Nothing was changed."
        } catch {
            notice = "Not saved: \(describe(error))"
        }
        return false
    }

    func pair(link: String) async -> Bool {
        notice = ""
        guard let device else { return false }
        let offer: PairingOffer
        do {
            offer = try PairingOffer(link: link)
        } catch let problem as PairingOffer.Problem {
            switch problem {
            case .notAPairingLink: notice = "That is not an agent-auth pairing link. Run `agent-auth pair` on the computer and paste what it prints."
            case .olderBroker: notice = "That link is from an older agent-auth. Update agent-auth on the computer."
            case .newerBroker: notice = "That link is from a newer agent-auth. Update this app."
            case .badRelay: notice = "The link has a relay address this app will not use."
            case .unreadable, .incomplete: notice = "The link is damaged or incomplete. Copy it again."
            }
            return false
        } catch {
            return false
        }
        guard let relay = RelayClient(relay: offer.relay, mailbox: offer.mailbox, token: offer.deviceToken) else {
            notice = "The link has a relay address this app will not use."
            return false
        }
        var next = settings
        let pairing = Pairing(offer: offer, now: Int64(Date().timeIntervalSince1970))
        next.pairings.removeAll { $0.id == pairing.id }
        next.pairings.append(pairing)
        // The secret in the link stays in memory only for this call.
        let message: JSON
        do { message = try device.message(secret: offer.secret) } catch {
            notice = "The link is damaged or incomplete. Copy it again."
            return false
        }
        let paired = await saveSettings(next, reason: "pair this Mac as an approver for \(offer.brokerID)") { _ in
            try await relay.sendPairing(message)
        }
        if paired {
            notice =
                pairing.isThisMac
                ? "Paired with an agent-auth on this Mac. By your rule a separate device must approve, so requests "
                    + "from it are blocked here unless you allow a site below."
                : "Paired. Now give this Mac the vault keys: run `agent-auth devices --grant \(device.deviceID)` on the "
                    + "computer and scan this Mac's code with your phone."
            startPolling()
        }
        return paired
    }

    /// Asks the agent-auth on this Mac for a pairing link, without the Terminal.
    func startLocalPairing() async {
        notice = ""
        busy = true
        defer { busy = false }
        do {
            let link = try await LocalPairing.start()
            pairingLink = link
            pairingLinkExpiry?.cancel()
            pairingLinkExpiry = Task { [weak self] in
                try? await Task.sleep(nanoseconds: 300 * 1_000_000_000)
                if !Task.isCancelled { self?.endLocalPairing() }
            }
        } catch LocalPairing.Failure.cancelled {
            notice = "Cancelled. No pairing was started."
        } catch LocalPairing.Failure.notInstalled {
            notice = "agent-auth was not found on this Mac. Install it, or run `agent-auth pair` where it is and paste the link below."
        } catch LocalPairing.Failure.untrusted {
            notice =
                "The agent-auth configuration in /etc/agent-auth is not owned by root, or is damaged. "
                + "It was not used. Reinstall separate-user mode."
        } catch LocalPairing.Failure.failed(let said) {
            notice = "Pairing was not started. " + said
        } catch {
            notice = "Pairing was not started."
        }
    }

    func endLocalPairing() {
        pairingLinkExpiry?.cancel()
        pairingLinkExpiry = nil
        pairingLink = nil
    }

    func unpair(_ pairing: Pairing) async {
        var next = settings
        next.pairings.removeAll { $0.id == pairing.id }
        if await saveSettings(next, reason: "stop approving for \(pairing.brokerID)") {
            pending.removeAll { $0.pairing.id == pairing.id }
        }
    }

    func setAllowedHere(_ origin: String, _ allowed: Bool) async {
        var next = settings
        if allowed { next.allowedHere.insert(origin) } else { next.allowedHere.remove(origin) }
        let reason =
            allowed
            ? "allow sign-ins to \(origin) to be approved on the same Mac the agent runs on"
            : "require a separate device again for \(origin)"
        _ = await saveSettings(next, reason: reason)
    }

    /// For the "changed without Touch ID" state: forget every pairing. Keys are kept.
    func resetPairing() async {
        // Start above the newest revision ever saved, so the reset itself is
        // not mistaken for an old file put back.
        settings = ApproverSettings(revisionAtLeast: highestSeenRevision())
        if await saveSettings(ApproverSettings(), reason: "reset this Mac's pairings") {
            pending = []
            phase = .ready
        }
    }

    private func highestSeenRevision() -> Int64 {
        guard let seen = Keychain.read("settings-revision"), let text = String(data: seen.data, encoding: .utf8),
            let value = Int64(text)
        else { return 0 }
        return value
    }

    // MARK: Requests

    func standing(of item: PendingRequest) -> SameMachine.Standing {
        SameMachine.standing(
            brokerMachine: item.pairing.brokerMachine, thisMachine: Platform.machineID, origin: item.request.origin,
            allowed: settings.allowedHere)
    }

    private func startPolling() {
        guard poller == nil else { return }
        poller = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    func refresh() async {
        guard phase == .ready else { return }
        let now = Int64(Date().timeIntervalSince1970)
        var found: [PendingRequest] = []
        var failed = 0
        for pairing in settings.pairings {
            guard let relay = RelayClient(relay: pairing.relay, mailbox: pairing.mailbox, token: pairing.deviceToken) else {
                failed += 1
                continue
            }
            guard let items = try? await relay.pending() else {
                failed += 1
                // One missed poll is not the request going away: keep what was
                // on screen for this computer until it expires or is answered,
                // or a card vanishes under the pointer and comes back.
                found.append(contentsOf: pending.filter {
                    $0.pairing == pairing && $0.request.expiresAt > now && !answered.contains($0.id)
                })
                continue
            }
            for item in items {
                // Judged against the key of the pairing whose mailbox it came
                // from, so one computer (or its relay) cannot speak for another.
                switch Inbox.classify(envelope: item.envelope, broker: pairing.broker, now: now) {
                case .approval(let request):
                    let entry = PendingRequest(pairing: pairing, request: request)
                    if !answered.contains(entry.id) { found.append(entry) }
                case .dropped:
                    if countedDrops.insert(pairing.id + "/" + item.id).inserted { dropped += 1 }
                case .ignore:
                    break
                }
            }
        }
        unreachable = failed
        // The fetches above take time, and a computer may have been removed
        // meanwhile. Only what belongs to a pairing that still stands is shown.
        found = found.filter { settings.pairings.contains($0.pairing) }
        let isNew = found.contains { entry in !pending.contains { $0.id == entry.id } }
        pending = found
        if isNew { onNewRequest() }
    }

    func answer(_ item: PendingRequest, _ choice: Choice) async {
        notice = ""
        guard let identity else { return }
        guard settings.pairings.contains(item.pairing) else {
            pending.removeAll { $0.id == item.id }
            notice = "That computer is no longer paired with this Mac. No answer was sent."
            return
        }
        // Decided again here, not taken from what the window showed.
        if choice.verdict == .approve, standing(of: item) == .blocked {
            notice = "Blocked: this request comes from this Mac, and \(item.request.origin) is not allowed here."
            return
        }
        guard let relay = RelayClient(relay: item.pairing.relay, mailbox: item.pairing.mailbox, token: item.pairing.deviceToken)
        else { return }
        let request = item.request
        let verb = choice.verdict == .approve ? "approve" : "deny"
        // Shown by macOS in its own prompt, next to the fingerprint request.
        let reason = "\(verb) sign-in to \(request.origin) as \(request.account)"
        busy = true
        defer { busy = false }
        let brokerID = item.pairing.brokerID
        var created: HeldPasskey?
        do {
            let (signed, made) = try await withKeys(reason: reason) { unlocked -> (JSON, HeldPasskey?) in
                let now = Int64(Date().timeIntervalSince1970)
                var webauthn: JSON?
                var newKey: HeldPasskey?
                if choice.verdict == .approve, request.webauthn != nil {
                    // Planned from the request on screen and the keys this Mac
                    // holds, never from anything the computer says beyond that.
                    let plan = try WebAuthn.plan(request, deviceID: identity.deviceID, held: EnclavePasskeys.list())
                    let id = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
                    let out = try WebAuthn.perform(
                        plan, request: request, brokerID: brokerID, keys: EnclavePasskeys.Keys(context: unlocked.context),
                        now: now, newCredentialID: id)
                    webauthn = out.result
                    newKey = out.created
                }
                let signed = try Decide.signedDecision(
                    for: request, deviceID: identity.deviceID, choice: choice, now: now, keys: unlocked, webauthn: webauthn)
                return (signed, newKey)
            }
            created = made
            do {
                try await relay.decide(requestID: request.id, signed: signed)
            } catch let failure as RelayClient.Failure where failure.status == 0 || (400..<500).contains(failure.status) {
                throw failure  // plainly refused: the key never reached the site, so it is deleted below
            } catch {
                // A dropped connection can come after the relay passed the
                // answer on, and the site may now hold this key. Keep it.
                created = nil
                if let made { try? EnclavePasskeys.remember(made) }
                throw error
            }
            // Delivered: from here the key belongs to the site's records too.
            created = nil
            if let made { try EnclavePasskeys.remember(made) }
            answered.insert(item.id)
            pending.removeAll { $0.id == item.id }
        } catch let problem as CeremonyProblem {
            notice = "Not approved. \(problem.text)"
        } catch is KeyUseCancelled {
            notice = "Cancelled. No answer was sent."
        } catch is Sealed.OpenError {
            notice =
                "Not approved. This request carried a key that does not belong to \(request.origin) as "
                + "\(request.account), or was not sealed to this Mac. Nothing was released."
        } catch let failure as RelayClient.Failure {
            notice = "The answer could not be delivered (relay said \(failure.status)). The request may have expired."
        } catch {
            notice = "No answer was sent: \(describe(error))"
        }
        // A key made for an answer that never arrived would be an orphan.
        if let created { Keychain.delete(EnclavePasskeys.keyAccount(created.credentialID)) }
    }

    /// For a passkey request: what this Mac would do, or why it cannot.
    func ceremony(of item: PendingRequest) -> Result<CeremonyPlan, CeremonyProblem>? {
        guard item.request.webauthn != nil, let identity else { return nil }
        do {
            return .success(try WebAuthn.plan(item.request, deviceID: identity.deviceID, held: EnclavePasskeys.list()))
        } catch let problem as CeremonyProblem {
            return .failure(problem)
        } catch {
            return .failure(.badClientData)
        }
    }

    private func describe(_ error: Error) -> String {
        if let failure = error as? RelayClient.Failure { return "the relay answered \(failure.status)" }
        return error.localizedDescription
    }
}

extension ApproverSettings {
    init(revisionAtLeast revision: Int64) {
        self.init()
        self.revision = revision
    }
}
