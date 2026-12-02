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
                Text(verbatim: model.notice)
                    .font(.callout)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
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
                Button("Reset pairing…") { Task { await model.resetPairing() } }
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
                    Text("Not paired with any computer yet. Pair one under Computers.").foregroundColor(.secondary)
                } else if model.pending.isEmpty {
                    Text("Nothing is waiting for approval.").foregroundColor(.secondary)
                }
                ForEach(model.pending) { item in
                    RequestCard(item: item)
                }
                if model.dropped > 0 {
                    Text(
                        "\(model.dropped) message(s) were discarded because they were not signed by a paired computer."
                    )
                    .font(.callout).foregroundColor(.orange)
                }
                if model.unreachable > 0 {
                    Text("\(model.unreachable) paired computer(s) could not be reached.")
                        .font(.callout).foregroundColor(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }
}

struct RequestCard: View {
    @EnvironmentObject var model: AppModel
    let item: PendingRequest
    @State private var ttl: Int64 = 0
    @State private var code = ""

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
            row("Computer", plain(item.pairing.brokerID, limit: 60))
            // Counts down, so a request about to lapse is not approved into nothing.
            TimelineView(.periodic(from: Date(), by: 1)) { context in
                let left = max(0, Int(request.expiresAt) - Int(context.date.timeIntervalSince1970))
                Text(verbatim: left > 0 ? "Expires in \(left / 60):\(left % 60 < 10 ? "0" : "")\(left % 60)" : "Expired")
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
                        + "cannot be approved here. Approve it on your phone, or allow this site under Computers."
                )
                .font(.callout).foregroundColor(.red)
                .fixedSize(horizontal: false, vertical: true)
            }

            if standing != .blocked {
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
                if standing != .blocked {
                    Button("Approve with \(model.strengthLabel)…") {
                        Task { await model.answer(item, Choice(verdict: .approve, ttl: ttl, otp: code)) }
                    }
                    .disabled(ceremonyBlocked || (request.wantsOTP && code.trimmingCharacters(in: .whitespaces).isEmpty))
                }
            }
            .disabled(model.busy)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.4)))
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
    @State private var link = ""
    @State private var site = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Pair with the agent-auth on this Mac").font(.headline)
                Text(
                    "Starts a pairing without the Terminal and shows the code for your phone to scan. "
                        + "If agent-auth runs as its own user, macOS asks for an administrator's password first: "
                        + "adding an approver is not something a program should be able to do unasked."
                )
                .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                if let link = model.pairingLink {
                    if let code = LocalPairing.code(for: link) {
                        Image(nsImage: code).interpolation(.none).resizable().frame(width: 260, height: 260)
                            .background(Color.white)
                    }
                    Text("In the agent-auth app on your phone choose Pair a computer and scan this. It works for five minutes, once.")
                        .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button("Pair this Mac instead…") {
                            model.endLocalPairing()
                            Task { _ = await model.pair(link: link) }
                        }
                        .disabled(model.busy)
                        Button("Done") { model.endLocalPairing() }
                    }
                } else {
                    Button("Start pairing…") { Task { await model.startLocalPairing() } }.disabled(model.busy)
                }

                Divider()
                Text("Pair a computer").font(.headline)
                Text("Run `agent-auth pair` on the computer and paste the link it prints. Treat the link like a password.")
                    .font(.callout).foregroundColor(.secondary)
                HStack {
                    // Secure field: the link holds the pairing secret, so it is not shown or kept.
                    SecureField("agentauth://pair#…", text: $link)
                    Button("Pair…") {
                        let pasted = link
                        link = ""
                        Task { _ = await model.pair(link: pasted) }
                    }
                    .disabled(link.isEmpty || model.busy)
                }

                Divider()
                Text("Paired computers").font(.headline)
                if model.settings.pairings.isEmpty {
                    Text("None.").foregroundColor(.secondary)
                }
                ForEach(model.settings.pairings) { pairing in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(verbatim: pairing.brokerID)
                            Text(verbatim: (pairing.isThisMac ? "On this Mac" : "Another computer") + " · via " + pairing.relay)
                                .font(.callout).foregroundColor(pairing.isThisMac ? .orange : .secondary)
                        }
                        Spacer()
                        Button("Remove…") { Task { await model.unpair(pairing) } }.disabled(model.busy)
                    }
                }

                Divider()
                Text("Sites this Mac may approve for its own agent").font(.headline)
                Text(
                    "Normally a login requested by an agent on this Mac must be approved on a separate device, "
                        + "because a program on this Mac could show you one site while asking about another. "
                        + "Add a site here only if you accept that for it. Each change needs \(model.strengthLabel)."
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
                        if let origin = ComputersView.origin(from: site) {
                            site = ""
                            Task { await model.setAllowedHere(origin, true) }
                        } else {
                            model.notice = "Enter a full address such as https://staging.example"
                        }
                    }
                    .disabled(site.isEmpty || model.busy)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }

    /// Scheme, host and non-default port, written the way the computer writes
    /// origins, so the entry matches what requests carry.
    static func origin(from text: String) -> String? {
        guard let parts = URLComponents(string: text.trimmingCharacters(in: .whitespaces)),
            let scheme = parts.scheme?.lowercased(), scheme == "https" || scheme == "http",
            let host = parts.host?.lowercased(), !host.isEmpty, parts.user == nil
        else { return nil }
        let standard = scheme == "https" ? 443 : 80
        let port = parts.port.flatMap { $0 == standard ? nil : ":\($0)" } ?? ""
        return "\(scheme)://\(host)\(port)"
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
                    Text("Give this Mac the vault keys").font(.headline)
                    Text(
                        "On the computer run `agent-auth devices --grant \(device.deviceID)`, then scan this code with "
                            + "the phone that already approves. The phone hands the keys to exactly this Mac."
                    )
                    .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    if let uri = try? device.cardURI(), let image = QRCode.image(for: uri) {
                        Image(nsImage: image).interpolation(.none).resizable().frame(width: 240, height: 240)
                            .background(Color.white)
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
