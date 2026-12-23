import AppKit
import ApproverCore
import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

struct MainView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            switch model.phase {
            case .needsKeys:
                SetupView()
            case .broken(let message):
                BrokenView(message: message)
            case .ready:
                TabView(selection: $model.tab) {
                    RequestsView().tabItem { Text("Requests") }.tag(0)
                    ComputersView().tabItem { Text("Computers") }.tag(1)
                    ThisMacView().tabItem { Text("This Mac") }.tag(2)
                    ManageView().tabItem { Text("Manage") }.tag(3)
                }
                .padding(12)
            }
            if !model.notice.isEmpty {
                Divider()
                HStack(alignment: .top) {
                    Text(verbatim: model.notice)
                        .font(.callout)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Dismiss") { model.notice = "" }.controlSize(.small)
                }
                .padding(12)
            }
        }
        .frame(minWidth: 520, minHeight: 520)
    }
}

struct SetupView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Make this Mac an approver").font(.title2).bold()
            Text(
                "This creates two keys inside this Mac's Secure Enclave. They cannot be copied off this Mac, "
                    + "and every use needs \(EnclaveKeys.strengthAvailable.rawValue).")
            if EnclaveKeys.strengthAvailable == .presence {
                Text(
                    "This Mac has no Touch ID, so approvals will accept the login password or an Apple Watch. "
                        + "That is weaker than a fingerprint: anyone who knows the password can approve."
                )
                .foregroundColor(.orange)
            }
            Button("Create keys") { model.createKeys() }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

struct BrokenView: View {
    @EnvironmentObject var model: AppModel
    let message: String

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Approvals are switched off").font(.title2).bold().foregroundColor(.red)
            Text(verbatim: message).fixedSize(horizontal: false, vertical: true)
            if model.keys != nil {
                Button("Reset pairing…") { Task { await model.resetPairing() } }.disabled(model.busy)
            } else {
                Button("Try again") { model.start() }
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

// MARK: Requests

struct RequestsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if model.settings.pairings.isEmpty {
                    Text("Not paired with any computer yet.").foregroundColor(.secondary)
                    Button("Pair a computer…") {
                        model.pairingAim = .thisMac
                        model.tab = 1
                    }
                } else if model.pending.isEmpty {
                    Text("Nothing is waiting for approval.").foregroundColor(.secondary)
                }
                ForEach(model.pending) { item in
                    RequestCard(item: item)
                }
                if !model.outcomes.entries.isEmpty {
                    Text("Recent").font(.headline)
                    ForEach(model.outcomes.entries) { entry in
                        OutcomeRow(entry: entry)
                    }
                }
                if model.dropped > 0 {
                    Text(
                        "\(model.dropped) message(s) were discarded because they were not signed by a paired computer."
                    )
                    .font(.callout).foregroundColor(.orange)
                }
                ForEach(model.settings.pairings.filter { model.troubles[$0.id] != nil }) { pairing in
                    Text(verbatim: "Requests from \(model.name(of: pairing)) cannot be fetched: \(model.troubles[pairing.id] ?? "").")
                        .font(.callout).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }
}

/// One request that has left the screen, and how it ended.
struct OutcomeRow: View {
    let entry: Outcomes.Entry

    private var ending: (symbol: String, words: String) {
        switch entry.ending {
        case .approved: return ("checkmark.circle", "Approved here")
        case .denied: return ("xmark.circle", "Denied here")
        case .expired: return ("clock", "Expired without an answer")
        case .answeredElsewhere: return ("iphone", "Answered on another device, or no longer needed")
        case .unconfirmed: return ("questionmark.circle", "Your answer may not have arrived. Check on the computer")
        case .notAccepted:
            return (
                "exclamationmark.triangle",
                "Your answer was not accepted: that computer does not count this Mac as an approver yet. "
                    + "Choose Check under Computers to see why."
            )
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: ending.symbol).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: "\(entry.origin.prefix(200)) as \(entry.account.prefix(200))")
                Text(
                    verbatim: ending.words + " · "
                        + Date(timeIntervalSince1970: TimeInterval(entry.at)).formatted(date: .omitted, time: .shortened)
                )
                .font(.callout)
                .foregroundColor(entry.ending == .notAccepted || entry.ending == .unconfirmed ? .orange : .secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct RequestCard: View {
    @EnvironmentObject var model: AppModel
    let item: PendingRequest
    @State private var ttl: Int64 = 0
    @State private var code = ""
    @State private var others: [String]?

    private var request: ApprovalRequest { item.request }

    /// Text from the agent or the computer, cut short and shown as plain
    /// characters so it cannot style itself or crowd out the real fields.
    private func plain(_ text: String, limit: Int = 200) -> String {
        let flat = text.unicodeScalars.map { $0.properties.generalCategory == .control ? " " : String($0) }.joined()
        return flat.count > limit ? String(flat.prefix(limit)) + "…" : flat
    }

    var body: some View {
        let standing = model.standing(of: item)
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: plain(request.origin)).font(.title3).bold().textSelection(.enabled)
            row("Account", plain(request.account))
            row("Will use", request.methods.map { plain($0, limit: 20) }.joined(separator: ", "))
            row("Asked by", plain(request.agentClient, limit: 60) + " · session " + plain(request.agentSession, limit: 60))
            row("Computer", plain(model.name(of: item.pairing), limit: 60))
            // Counts down, so a request about to lapse is not approved into nothing.
            TimelineView(.periodic(from: Date(), by: 1)) { context in
                let left = max(0, Int(request.expiresAt) - Int(context.date.timeIntervalSince1970))
                // With minutes to answer, an old request may no longer be wanted.
                let age = max(0, Int(context.date.timeIntervalSince1970) - Int(request.createdAt)) / 60
                let asked = age == 0 ? "Asked just now" : "Asked \(age) min ago"
                Text(verbatim: left > 0 ? "\(asked) · expires in \(left / 60):\(left % 60 < 10 ? "0" : "")\(left % 60)" : "Expired")
                    .font(.callout)
                    .foregroundColor(left < 20 ? .red : .secondary)
            }
            if !request.reason.isEmpty {
                row("Agent says", "“" + plain(request.reason) + "” (not verified)")
            }

            let ceremony = model.ceremony(of: item)
            switch ceremony {
            case .none:
                EmptyView()
            case .some(.failure(let problem)):
                Text(problem.text).font(.callout).foregroundColor(.red).fixedSize(horizontal: false, vertical: true)
            case .some(.success(.create(let rpID, let userName))):
                Text(
                    "Create the agent's passkey for \(plain(rpID, limit: 80))"
                        + (userName.isEmpty ? "" : " (account \(plain(userName, limit: 80)))")
                        + " in this Mac's Secure Enclave. It can never be copied off this Mac, and every sign-in "
                        + "with it will ask you here."
                )
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            case .some(.success(.get(let rpID, _, _, _))):
                Text(
                    "Sign in to \(plain(rpID, limit: 80)) with the agent's passkey from this Mac's Secure Enclave. "
                        + "The signature works for this one sign-in only."
                )
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            let ceremonyBlocked: Bool = {
                if case .some(.failure) = ceremony { return true }
                return false
            }()

            switch standing {
            case .separate:
                EmptyView()
            case .allowed:
                Text("Requested by an agent on this Mac. You allowed this site to be approved here.")
                    .font(.callout).foregroundColor(.orange)
            case .blocked:
                Text(
                    "Requested by an agent on this Mac. Your rule is that a separate device approves, so this "
                        + "cannot be approved here. Approve it on your phone, or allow this site under Computers. You can deny it here."
                )
                .font(.callout).foregroundColor(.red)
                .fixedSize(horizontal: false, vertical: true)
            }

            let keysMissing = model.identity.map { request.keyStanding(deviceID: $0.deviceID) == .missing } ?? false
            if standing != .blocked, keysMissing {
                Text(
                    "This Mac does not hold the keys for this login, so it cannot approve it: the site accepts other "
                        + "approvers only, or this Mac has not been given the vault keys yet (see This Mac). Approve it on your phone."
                )
                .font(.callout).foregroundColor(.red)
                .fixedSize(horizontal: false, vertical: true)
            }
            let canApprove = standing != .blocked && !keysMissing

            if canApprove {
                if request.wantsOTP {
                    TextField("Code the site sent you", text: $code).frame(maxWidth: 220)
                }
                let choices = Decide.grantChoices(maxTTL: request.maxTTL)
                if !choices.isEmpty {
                    Picker("Approve for", selection: $ttl) {
                        Text("this once").tag(Int64(0))
                        ForEach(choices, id: \.self) { choice in
                            Text(choice.label).tag(choice.ttl)
                        }
                    }
                    .frame(maxWidth: 260)
                }
            }

            HStack {
                // Neither button is the default: Return must never answer a request.
                Button("Deny") { Task { await model.answer(item, Choice(verdict: .deny)) } }
                if canApprove {
                    Button("Approve with \(model.strengthLabel)…") {
                        Task { await model.answer(item, Choice(verdict: .approve, ttl: ttl, otp: code)) }
                    }
                    .disabled(ceremonyBlocked || (request.wantsOTP && code.trimmingCharacters(in: .whitespaces).isEmpty))
                }
            }
            .disabled(model.busy)
            otherAccount.disabled(model.busy)
            if model.answering == item.id {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(verbatim: model.stage).font(.callout)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.4)))
    }

    @ViewBuilder private var otherAccount: some View {
        if let others {
            if others.isEmpty {
                Text("No other account can be used here.").font(.callout).foregroundColor(.secondary)
            } else {
                Text("The computer asks again for the account you pick. Nothing is approved until you approve that.")
                    .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(others, id: \.self) { label in
                    Button("Use \(plain(label, limit: 60))…") { Task { await model.switchAccount(item, to: label) } }
                }
            }
        } else {
            Button("Use another account…") { Task { others = await model.otherAccounts(for: item) } }
                .buttonStyle(.link)
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundColor(.secondary).frame(width: 90, alignment: .leading)
            Text(verbatim: value).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: Computers

struct ComputersView: View {
    @EnvironmentObject var model: AppModel
    @State private var site = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Paired computers").font(.headline)
                if model.settings.pairings.isEmpty {
                    Text("None.").foregroundColor(.secondary)
                }
                ForEach(model.settings.pairings) { pairing in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(verbatim: model.name(of: pairing))
                            Text(verbatim: "\(pairing.brokerID) · via \(pairing.relay)")
                                .font(.callout).foregroundColor(.secondary).textSelection(.enabled)
                            if pairing.isThisMac {
                                Text("Its agent runs on this Mac, so sign-ins need a separate device unless you allow a site below.")
                                    .font(.callout).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                            }
                            if let standing = model.standings[pairing.id] {
                                Text(verbatim: ComputersView.label(standing)).font(.callout)
                                    .foregroundColor(standing == .owner || standing == .approver ? .secondary : .orange)
                            }
                        }
                        Spacer()
                        Button("Check…") { Task { await model.check(pairing) } }
                            .help("Ask this computer whether it counts this Mac as an approver")
                            .accessibilityLabel("Check \(model.name(of: pairing))")
                        Button("Remove…") { Task { await model.unpair(pairing) } }
                            .accessibilityLabel("Remove \(model.name(of: pairing))")
                    }
                    .disabled(model.busy)
                }
                if model.pairingAim == nil {
                    HStack {
                        Button("Pair a computer…") { model.pairingAim = .thisMac }
                        if !model.settings.pairings.isEmpty {
                            Button("Add a phone or another Mac…") { model.pairingAim = .anotherDevice }
                        }
                    }
                    .disabled(model.busy)
                } else {
                    PairPanel()
                }

                Divider()
                Text("Sites this Mac may approve for its own agent").font(.headline)
                Text(
                    "Normally a login requested by an agent on this Mac must be approved on a separate device, "
                        + "because a program on this Mac could show you one site while asking about another. "
                        + "Add a site here only if you accept that for it. agent-auth keeps the same rule itself: allow the "
                        + "site there too, in its rules under Manage, Sites. Each change needs \(model.strengthLabel)."
                )
                .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(model.settings.allowedHere.sorted(), id: \.self) { origin in
                    HStack {
                        Text(verbatim: origin)
                        Spacer()
                        Button("Remove…") { Task { await model.setAllowedHere(origin, false) } }.disabled(model.busy)
                    }
                }
                HStack {
                    TextField("https://staging.example", text: $site)
                    Button("Allow…") {
                        if let origin = SiteAddress.origin(from: site) {
                            Task {
                                await model.setAllowedHere(origin, true)
                                if model.settings.allowedHere.contains(origin) { site = "" }
                            }
                        } else {
                            model.notice =
                                "Enter an address such as https://staging.example. A name with letters outside a to z "
                                + "goes in its xn-- form."
                        }
                    }
                    .disabled(site.isEmpty || model.busy)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }

    static func label(_ standing: Standing) -> String {
        switch standing {
        case .owner: return "Approver and owner"
        case .approver: return "Approver"
        case .waiting: return "Waiting for an existing approver to confirm this Mac"
        case .unknown: return "This computer does not list this Mac; pair again"
        case .unanswered: return "Not confirmed by the computer yet"
        }
    }
}

/// The one place pairing starts, whichever tab asked for it.
struct PairPanel: View {
    @EnvironmentObject var model: AppModel
    @State private var link = ""
    @State private var chosen: String?

    /// The computer a new device is added to.
    private var target: Pairing? {
        model.settings.pairings.first { $0.id == chosen } ?? model.settings.pairings.first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Pair").font(.headline)
                Spacer()
                Button("Close") {
                    model.endLocalPairing()
                    model.pairingAim = nil
                }
                .disabled(model.busy)
            }
            Picker("What to pair", selection: $model.pairingAim) {
                Text("This Mac with a computer").tag(Optional(AppModel.PairingAim.thisMac))
                Text("A phone or another Mac").tag(Optional(AppModel.PairingAim.anotherDevice))
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .disabled(model.busy)
            if model.pairingAim == .anotherDevice { anotherDevice } else { thisMac }
            if model.busy {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(verbatim: model.stage.isEmpty ? "Waiting…" : model.stage).font(.callout)
                }
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.4)))
    }

    @ViewBuilder
    private var thisMac: some View {
        Text("On the computer the agent runs on, run this in a terminal. It prints a link; copy it and paste it here within five minutes.")
            .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
        CommandRow(text: "agent-auth pair")
        HStack {
            // Secure field: the link holds the pairing secret, so it is not shown or kept.
            SecureField("Pairing link (agentauth://pair#…)", text: $link)
            Button("Pair with \(model.strengthLabel)…") {
                let pasted = link
                Task {
                    // Kept if it failed, so a cancelled prompt does not mean copying the link again.
                    if await model.pair(link: pasted) { link = "" }
                }
            }
            .disabled(link.isEmpty)
        }
        .disabled(model.busy)
        if LocalPairing.isAvailable {
            Button("Get the link from the agent-auth on this Mac…") { Task { await model.startLocalPairing(.thisMac) } }
                .disabled(model.busy)
            Text("If agent-auth runs as its own user, macOS asks for an administrator's password first.")
                .font(.caption).foregroundColor(.secondary)
        }
    }

    @ViewBuilder
    private var anotherDevice: some View {
        if let shown = model.pairingLink {
            if let code = QRCode.image(for: shown) {
                Image(nsImage: code).interpolation(.none).resizable().frame(width: 260, height: 260)
                    .background(Color.white)
                    .accessibilityLabel("Pairing code for a phone to scan")
            }
            Text(
                "In the agent-auth app on the phone choose Pair a computer and scan this. It works once, for five minutes. "
                    + "Show it only to the device you are pairing."
            )
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Text(
                "Unless it is the first, the new device cannot approve until an approver you already have confirms it: "
                    + "Manage, Devices, then Give it the vault keys."
            )
            .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Copy as a link for another Mac") { Clipboard.copy(shown) }
                Button("Done") {
                    model.endLocalPairing()
                    model.pairingAim = nil
                }
            }
        } else if let target {
            if model.settings.pairings.count > 1 {
                Picker("Add it to", selection: Binding(get: { target.id }, set: { chosen = $0 })) {
                    ForEach(model.settings.pairings) { pairing in
                        Text(verbatim: model.name(of: pairing)).tag(pairing.id)
                    }
                }
                .frame(maxWidth: 360)
            }
            let standing = model.standings[target.id]
            if standing == .approver || standing == .waiting {
                Text(
                    "Only the owner of \(model.name(of: target)) (the first approver paired with it) can add another. Do this on "
                        + "that device, or run `agent-auth pair` on the computer."
                )
                .font(.callout).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Shows a code for the new device to scan.").font(.callout).foregroundColor(.secondary)
                Button("Show a code with \(model.strengthLabel)…") { Task { await model.startPairing(on: target) } }
                    .disabled(model.busy)
            }
        } else if LocalPairing.isAvailable {
            Text(
                "Shows a code from the agent-auth on this Mac for a phone to scan. If agent-auth runs as its own user, macOS "
                    + "asks for an administrator's password first."
            )
            .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            Button("Show a code…") { Task { await model.startLocalPairing(.anotherDevice) } }.disabled(model.busy)
        } else {
            Text("On the computer the agent runs on, run this in a terminal and scan the code it shows with the new device.")
                .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            CommandRow(text: "agent-auth pair")
        }
    }
}

enum Clipboard {
    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// A command to run in a terminal, with a button to copy it.
struct CommandRow: View {
    let text: String

    var body: some View {
        HStack {
            Text(verbatim: text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            Button("Copy") { Clipboard.copy(text) }.controlSize(.small).accessibilityLabel("Copy the command \(text)")
        }
    }
}

// MARK: This Mac

struct ThisMacView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if let device = model.device, let keys = model.keys {
                    Text(verbatim: device.name).font(.headline)
                    Text(verbatim: "Device id: \(device.deviceID)").textSelection(.enabled)
                    Text("Keys: Secure Enclave, unlocked by \(model.strengthLabel), handles kept in the \(keys.place.rawValue).")
                        .font(.callout).foregroundColor(.secondary)
                    if keys.place == .login {
                        Text(
                            "This build is not signed with a developer identity, so macOS cannot tie the key handles "
                                + "to this app alone. The keys still cannot be used without \(model.strengthLabel)."
                        )
                        .font(.callout).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                    Divider()
                    Text("Confirm this Mac and give it the vault keys").font(.headline)
                    Text(
                        "Needed if another approver was paired before this Mac: until it confirms this Mac, nothing approved here "
                            + "counts. On the phone that already approves open the computer, then Devices, choose this Mac, and scan "
                            + "this code. Or start it on the computer with the command below, then scan."
                    )
                    .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    CommandRow(text: "agent-auth devices --grant \(device.deviceID)")
                    if let uri = try? device.cardURI(), let image = QRCode.image(for: uri) {
                        Image(nsImage: image).interpolation(.none).resizable().frame(width: 240, height: 240)
                            .background(Color.white)
                            .accessibilityLabel("This Mac's code, for a phone to scan")
                    }
                }
                Divider()
                // A menu bar app has no Dock icon and no menu, so there was no way to quit it.
                Button("Quit agent-auth") { NSApp.terminate(nil) }
                Text("While it is not running, this Mac cannot approve anything. Your phone still can.")
                    .font(.caption).foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }
}

enum QRCode {
    static func image(for text: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else { return nil }
        let rep = NSCIImageRep(ciImage: output)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }
}

extension AppModel {
    var strengthLabel: String {
        // What the keys were made with cannot be read back cheaply; what this
        // Mac offers now is what the system prompt will ask for.
        EnclaveKeys.strengthAvailable.rawValue
    }
}
