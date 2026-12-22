import ApproverCore
import Combine
import CryptoKit
import Foundation
import Security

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
    @Published var settings = ApproverSettings() {
        didSet { if oldValue.pairings != settings.pairings { onPairingsChanged() } }
    }
    @Published var pending: [PendingRequest] = []
    /// What became of the last few requests.
    @Published private(set) var outcomes = Outcomes()
    /// The tab the window shows: 0 is Requests. Set when a request arrives, so it is what the window opens on.
    @Published var tab = 0 {
        didSet { if tab != oldValue { notice = "" } }  // it was about what was done on the other tab
    }
    /// Envelopes that failed verification. A number only: their contents are never shown.
    @Published var dropped = 0
    /// Why a computer's requests cannot be fetched, by pairing id. Only after two tries in a row: one missed poll is not news.
    @Published private(set) var troubles: [String: String] = [:]
    @Published var notice = "" {
        didSet { if !notice.isEmpty, notice != oldValue { onNotice(notice) } }
    }
    @Published var busy = false
    /// The request being answered, and what is happening to it.
    @Published private(set) var answering: String?
    @Published private(set) var stage = ""
    /// What each computer has said about this Mac since the app started, by pairing id.
    @Published private(set) var standings: [String: Standing] = [:]
    @Published private(set) var computerNames: [String: String] = [:]

    enum PairingAim: String {
        case thisMac
        case anotherDevice
    }
    /// What the pairing panel under Computers is open for; nil when it is closed.
    @Published var pairingAim: PairingAim?
    /// A pairing started from this app, shown as a code for a phone to scan.
    /// It holds the pairing secret: kept in memory only, and dropped after five minutes.
    @Published private(set) var pairingLink: String?
    private var pairingLinkExpiry: Task<Void, Never>?

    /// Called when a request arrives, so the window can come to the front.
    var onNewRequest: () -> Void = {}
    /// Called when a Touch ID or password prompt has closed, approved or cancelled, to bring the window back.
    var onAuthenticationEnded: () -> Void = {}
    var onPairingsChanged: () -> Void = {}
    /// Called with each new notice, to have it read aloud.
    var onNotice: (String) -> Void = { _ in }

    /// More than 0 while keys are unlocked or a system prompt is up.
    private(set) var prompting = 0
    private var countedDrops: Set<String> = []
    private var polling: Set<String> = []
    private var missedPolls: [String: Int] = [:]
    private var clients: [String: AdminClient] = [:]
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
                    + "invalidated by a fingerprint change. (\(Self.describe(error)))")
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
                "The list of paired computers was changed without Touch ID, removed, or replaced with an older copy. "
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
            notice = "Could not create keys: \(Self.describe(error))"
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
        prompting += 1
        defer {
            prompting -= 1
            onAuthenticationEnded()
        }
        return try await Task.detached {
            let unlocked = try keys.unlock(reason: reason)
            defer { unlocked.lock() }
            return try await work(unlocked)
        }.value
    }

    private func saveSettings(_ changed: ApproverSettings, reason: String) async -> Bool {
        guard !busy else { return false }
        notice = ""
        var next = changed
        next.revision = settings.revision + 1
        let toSave = next
        busy = true
        defer { busy = false }
        do {
            try await withKeys(reason: reason) { unlocked in
                try SettingsStore.write(try SettingsStore.sign(toSave, keys: unlocked), revision: toSave.revision)
            }
            settings = toSave
            return true
        } catch is KeyUseCancelled {
            notice = "Cancelled. Nothing was changed."
        } catch {
            notice = "Not saved: \(Self.describe(error))"
        }
        return false
    }

    /// The admin API of one paired computer. Kept, so its read session is shared by every screen.
    func client(for pairing: Pairing) throws -> AdminClient {
        if let known = clients[pairing.id] { return known }
        let made = try makeClient(for: pairing)
        clients[pairing.id] = made
        return made
    }

    private func makeClient(for pairing: Pairing) throws -> AdminClient {
        guard let identity else { throw Admin.Problem.badInput("this Mac has no identity yet") }
        let transport: AdminTransport
        switch pairing.route {
        case .loopback:
            transport = LocalAdminTransport(port: LocalInstall.port)
        case .relay:
            guard let relay = RelayClient(relay: pairing.relay, mailbox: pairing.mailbox, token: pairing.deviceToken) else {
                throw Admin.Problem.badInput("the pairing has a relay address this app will not use")
            }
            transport = RelayAdminTransport(relay: relay)
        }
        return AdminClient(
            target: .init(brokerID: pairing.brokerID, brokerPublicKey: pairing.brokerPublicKey, deviceID: identity.deviceID),
            transport: transport, unlocking: self)
    }

    /// The name the computer gave itself, or its id until it has said.
    func name(of pairing: Pairing) -> String {
        if pairing.route == .loopback { return "This Mac" }
        return computerNames[pairing.id] ?? pairing.brokerID
    }

    /// Takes in what a computer has told `client` about itself and this Mac.
    func learn(from client: AdminClient, about pairing: Pairing) async {
        let (computer, owner) = (await client.computer, await client.isOwner)
        if let computer {
            let name = String(computer.prefix(60))
            if computerNames[pairing.id] != name { computerNames[pairing.id] = name }
        }
        if let owner {
            let standing: Standing = owner ? .owner : .approver
            if standings[pairing.id] != standing { standings[pairing.id] = standing }
        }
    }

    func note(_ standing: Standing, for pairing: Pairing) { standings[pairing.id] = standing }

    /// Asks a computer whether this Mac counts as an approver yet.
    func check(_ pairing: Pairing) async {
        guard !busy else { return }
        notice = ""
        busy = true
        defer { busy = false }
        do {
            let client = try client(for: pairing)
            let standing = try await client.standing(reason: "ask \(name(of: pairing)) whether this Mac is an approver")
            await learn(from: client, about: pairing)
            standings[pairing.id] = standing
            notice = Self.explain(standing, isThisMac: pairing.isThisMac)
        } catch is KeyUseCancelled {
            notice = "Cancelled. Nothing was asked."
        } catch {
            notice = "Not checked: \(Self.describe(error))"
        }
    }

    static func explain(_ standing: Standing, isThisMac: Bool) -> String {
        let here =
            isThisMac
            ? " Requests from an agent on this Mac still need a separate device, unless you allow a site here." : ""
        switch standing {
        case .owner:
            return "This Mac is an approver for that computer, and its owner: it can also change rules and add approvers." + here
        case .approver:
            return "This Mac is an approver for that computer." + here
        case .waiting:
            return "Paired, but this Mac cannot approve yet: an approver you already have must confirm it. On that phone open "
                + "the computer, then Devices, choose this Mac, and scan the code shown here under This Mac."
        case .unknown:
            return "That computer does not list this Mac as paired. Pair with it again."
        case .unanswered(let why):
            return "The computer has not confirmed this Mac: \(Wording.sentence(why))"
        }
    }

    @discardableResult
    func pair(link: String) async -> Bool {
        notice = ""
        guard let device, !busy else { return false }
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
        next.revision = settings.revision + 1
        let toSave = next
        busy = true
        stage = "Waiting for \(strengthLabel), then for the computer to answer…"
        defer {
            busy = false
            stage = ""
        }
        do {
            let client = try makeClient(for: pairing)
            // agent-auth need not be running for a pairing to be recorded, so do not wait a full minute for it here.
            let quick: AdminTransport? = pairing.route == .relay ? RelayAdminTransport(relay: relay, waitSeconds: 20) : nil
            let standing = try await withKeys(reason: "pair this Mac as an approver for \(offer.brokerID)") { unlocked -> Standing in
                // Sign first. That is the fingerprint check, and it must come
                // before anything leaves this Mac: if the person cancels, the
                // computer must not have heard from us at all.
                let signed = try SettingsStore.sign(toSave, keys: unlocked)
                try await relay.sendPairing(message)
                // The relay takes a pairing for a link nobody is waiting on any
                // more. Only the computer can say that it has recorded this Mac.
                let standing = await client.standing(with: unlocked, patience: 25, by: quick)
                if standing != .unknown { try SettingsStore.write(signed, revision: toSave.revision) }
                return standing
            }
            guard standing != .unknown else {
                notice =
                    "Not paired: the computer did not take it. A pairing link works for five minutes and only the newest one "
                    + "counts. Get a new link and try again."
                return false
            }
            settings = toSave
            clients[pairing.id] = client
            await learn(from: client, about: pairing)
            standings[pairing.id] = standing
            if case .unanswered(let why) = standing {
                notice = "The pairing was sent, but the computer has not confirmed it: \(Wording.sentence(why)) Choose Check beside it in a moment."
            } else {
                notice = Self.explain(standing, isThisMac: pairing.isThisMac)
            }
            pairingAim = nil
            startPolling()
            return true
        } catch is KeyUseCancelled {
            notice = "Cancelled. Nothing was changed."
        } catch {
            notice = "Not paired: \(Wording.sentence(Self.describe(error)))"
        }
        return false
    }

    /// Asks the agent-auth on this Mac for a pairing link, without the Terminal:
    /// to pair this Mac with it, or to show to another device.
    func startLocalPairing(_ aim: PairingAim) async {
        guard !busy else { return }
        notice = ""
        busy = true
        let link: String
        do {
            link = try await LocalPairing.start()
            busy = false
        } catch {
            busy = false
            switch error {
            case LocalPairing.Failure.cancelled:
                notice = "Cancelled. No pairing was started."
            case LocalPairing.Failure.notInstalled:
                notice = "agent-auth was not found on this Mac."
            case LocalPairing.Failure.untrusted:
                notice =
                    "The agent-auth configuration in /etc/agent-auth is not owned by root, or is damaged. "
                    + "It was not used. Reinstall separate-user mode."
            case LocalPairing.Failure.failed(let said):
                notice = "Pairing was not started. " + said
            default:
                notice = "Pairing was not started."
            }
            return
        }
        switch aim {
        case .thisMac: await pair(link: link)
        case .anotherDevice: show(link: link)
        }
    }

    /// Asks a computer this Mac owns for a pairing link. This signed call takes
    /// the place of the administrator's password.
    func startPairing(on pairing: Pairing) async {
        guard !busy else { return }
        notice = ""
        busy = true
        defer { busy = false }
        do {
            let client = try client(for: pairing)
            let out: JSON
            do {
                out = try await client.write("devices.pair_start", reason: "start pairing a new approver with \(name(of: pairing))")
            } catch {
                await learn(from: client, about: pairing)
                throw error
            }
            await learn(from: client, about: pairing)
            guard let link = out["link"]?.stringValue, (try? PairingOffer(link: link)) != nil else {
                notice = "Pairing did not start: the computer's answer had no pairing link."
                return
            }
            show(link: link)
        } catch is KeyUseCancelled {
            notice = "Cancelled. No pairing was started."
        } catch {
            notice = "Pairing did not start: \(Wording.sentence(Self.describe(error)))"
        }
    }

    private func show(link: String) {
        pairingLink = link
        pairingLinkExpiry?.cancel()
        pairingLinkExpiry = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 300 * 1_000_000_000)
            if !Task.isCancelled { self?.endLocalPairing() }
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
        if await saveSettings(next, reason: "stop approving for \(name(of: pairing))") {
            forget(pairing.id)
            pending.removeAll { $0.pairing.id == pairing.id }
            notice =
                "Removed here. That computer may still list this Mac as an approver: remove it there too, under Devices in the "
                + "phone app or with `agent-auth devices --remove \(identity?.deviceID ?? "")`."
        }
    }

    private func forget(_ pairingID: String) {
        clients[pairingID] = nil
        standings[pairingID] = nil
        troubles[pairingID] = nil
        missedPolls[pairingID] = nil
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
            for id in Array(clients.keys) { forget(id) }
            phase = .ready
            notice = "Pairings were reset. Pair with your computers again."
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
                self?.refresh()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    /// Asks every computer's relay for waiting requests, each on its own, so
    /// one that hangs does not hold up the others: a request does not wait for long.
    func refresh() {
        guard phase == .ready else { return }
        for pairing in settings.pairings where polling.insert(pairing.id).inserted {
            Task {
                await poll(pairing)
                polling.remove(pairing.id)
            }
        }
    }

    private static var now: Int64 { Int64(Date().timeIntervalSince1970) }

    private func poll(_ pairing: Pairing) async {
        let askedAt = Self.now
        let items: [RelayClient.Pending]
        do {
            guard let relay = RelayClient(relay: pairing.relay, mailbox: pairing.mailbox, token: pairing.deviceToken) else {
                throw RelayClient.Failure(status: 0)
            }
            items = try await relay.pending()
            missedPolls[pairing.id] = nil
            if troubles[pairing.id] != nil { troubles[pairing.id] = nil }
        } catch {
            missedPolls[pairing.id, default: 0] += 1
            if missedPolls[pairing.id, default: 0] > 1, settings.pairings.contains(pairing) {
                let why = Self.describe(error)
                if troubles[pairing.id] != why { troubles[pairing.id] = why }
            }
            // One missed poll is not the request going away: keep what was on
            // screen for this computer until it expires or is answered, or a
            // card vanishes under the pointer and comes back.
            settle(pairing, found: pending.filter { $0.pairing == pairing && $0.request.expiresAt > Self.now }, askedAt: askedAt)
            return
        }
        // The fetch takes time, and the computer may have been removed
        // meanwhile. Only what belongs to a pairing that still stands is shown.
        guard settings.pairings.contains(pairing) else { return }
        var found: [PendingRequest] = []
        for item in items {
            // Judged against the key of the pairing whose mailbox it came
            // from, so one computer (or its relay) cannot speak for another.
            switch Inbox.classify(envelope: item.envelope, broker: pairing.broker, now: Self.now) {
            case .approval(let request):
                found.append(PendingRequest(pairing: pairing, request: request))
            case .dropped:
                if countedDrops.insert(pairing.id + "/" + item.id).inserted { dropped += 1 }
            case .ignore:
                break
            }
        }
        settle(pairing, found: found, askedAt: askedAt)
    }

    /// Puts one computer's requests on screen and records what became of those that left it.
    private func settle(_ pairing: Pairing, found: [PendingRequest], askedAt: Int64) {
        var next = outcomes
        next.update(
            shown: pending.filter { $0.pairing.id == pairing.id }.map { (id: $0.id, request: $0.request) },
            listed: Set(found.map(\.id)), askedAt: askedAt, now: Self.now)
        if next != outcomes { outcomes = next }
        let here = found.filter { !outcomes.isAnswered($0.id) }
        // Oldest first, so a new card appears below and never moves the buttons of one being read.
        let all = (pending.filter { $0.pairing.id != pairing.id } + here).sorted {
            ($0.request.expiresAt, $0.id) < ($1.request.expiresAt, $1.id)
        }
        let isNew = here.contains { entry in !pending.contains { $0.id == entry.id } }
        if all != pending { pending = all }
        if isNew {
            // "Approved the sign-in to X" must not stand above a new request for X.
            if tab == 0 { notice = "" }
            onNewRequest()
        }
    }

    func answer(_ item: PendingRequest, _ choice: Choice) async {
        // A second click before the window has redrawn must not ask for a second fingerprint.
        guard let identity, !busy else { return }
        notice = ""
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
        if choice.verdict == .approve, item.request.keyStanding(deviceID: identity.deviceID) == .missing {
            notice = "Not approved: this Mac does not hold the keys this login needs, so its approval would only end the request."
            return
        }
        guard let relay = RelayClient(relay: item.pairing.relay, mailbox: item.pairing.mailbox, token: item.pairing.deviceToken)
        else {
            notice = "No answer was sent: the pairing has a relay address this app will not use."
            return
        }
        let request = item.request
        guard request.expiresAt > Self.now else {
            notice = "No answer was sent: the request has expired."
            return
        }
        let verb = choice.verdict == .approve ? "approve" : "deny"
        // Shown by macOS in its own prompt, next to the fingerprint request.
        let reason = "\(verb) sign-in to \(request.origin) as \(request.account)"
        busy = true
        answering = item.id
        stage = "Waiting for \(strengthLabel)…"
        defer {
            busy = false
            answering = nil
            stage = ""
        }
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
            stage = "Sending your answer…"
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
            outcomes.answered(request, id: item.id, verdict: choice.verdict, now: Self.now)
            pending.removeAll { $0.id == item.id }
            if choice.verdict == .approve {
                notice = "Approved the sign-in to \(request.origin) as \(request.account)."
            } else {
                // The computer keeps the agent from asking again only on the word of an approver the site accepts.
                let counts = standing(of: item) != .blocked && request.keyStanding(deviceID: identity.deviceID) != .missing
                notice =
                    "Denied the sign-in to \(request.origin) as \(request.account)."
                    + (counts ? " The agent cannot ask for it again for 10 minutes." : "")
            }
        } catch let problem as CeremonyProblem {
            notice = "Not approved. \(problem.text)"
        } catch is KeyUseCancelled {
            notice = "Cancelled. No answer was sent."
        } catch is Sealed.OpenError {
            notice =
                "Not approved. This request carried a key that does not belong to \(request.origin) as "
                + "\(request.account), or was not sealed to this Mac. Nothing was released."
        } catch let failure as RelayClient.Failure {
            notice = "The answer was not delivered: \(Wording.sentence(Self.describe(failure)))"
        } catch is RelayClient.Unconfirmed {
            outcomes.unconfirmed(id: item.id, now: Self.now)
            notice =
                "The connection dropped, so your answer about \(request.origin) may not have arrived. "
                + "If the request is still here, answer again. If not, check on the computer."
        } catch is URLError {
            notice = "Your answer was not sent: the relay could not be reached. If the request is still here, answer again."
        } catch {
            notice = "No answer was sent: \(Wording.sentence(Self.describe(error)))"
        }
        // A key made for an answer that never arrived would be an orphan.
        if let created { Keychain.delete(EnclavePasskeys.keyAccount(created.credentialID)) }
    }

    /// The other logins that could be used for a request, by name. Nil when the computer did not say; `notice` then has why.
    func otherAccounts(for item: PendingRequest) async -> [String]? {
        guard !busy else { return nil }
        busy = true
        defer { busy = false }
        do {
            let answer = try await client(for: item.pairing).read("requests.accounts", ["request_id": .string(item.request.id)])
            return (answer["others"]?.arrayValue ?? []).compactMap { $0["label"]?.stringValue }
        } catch {
            notice = "The other accounts could not be listed: \(Wording.sentence(Self.describe(error)))"
            return nil
        }
    }

    /// Has the computer ask again for another account. Approves nothing: a new request arrives, to be answered like any other.
    func switchAccount(_ item: PendingRequest, to label: String) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            _ = try await client(for: item.pairing).write(
                "requests.switch_account", ["request_id": .string(item.request.id), "label": .string(label)],
                secrets: [:], reason: "ask again for \(label) on \(item.request.origin)")
            notice = "Asking again for \(label). Nothing is approved until you approve the new request."
            refresh()
        } catch is KeyUseCancelled {
            notice = "Cancelled. The request is unchanged."
        } catch {
            notice = "The account was not changed: \(Wording.sentence(Self.describe(error)))"
        }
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

    /// Failures in words, including those of the parts only this app has.
    static func describe(_ error: Error) -> String {
        switch error {
        case let problem as EnclaveKeys.Problem:
            switch problem {
            case .noSecureEnclave: return "this Mac has no Secure Enclave"
            case .alreadyExist: return "this Mac already has approver keys, but they could not be read"
            case .missing: return "this Mac's approver keys were not found"
            case .accessControl: return "macOS refused to protect the keys with \(EnclaveKeys.strengthAvailable.rawValue)"
            }
        case let failure as Keychain.Failure:
            let said = SecCopyErrorMessageString(failure.status, nil) as String?
            return "the keychain refused (\(said ?? "error \(failure.status)"))"
        default:
            return Wording.text(for: error)
        }
    }
}

extension AppModel: KeyUnlocking {
    nonisolated func withUnlockedKeys<T: Sendable>(reason: String, _ work: @escaping @Sendable (UnlockedKeys) async throws -> T)
        async throws -> T
    {
        try await withKeys(reason: reason) { unlocked in try await work(unlocked) }
    }
}

extension ApproverSettings {
    init(revisionAtLeast revision: Int64) {
        self.init()
        self.revision = revision
    }
}
