import AppKit
import ApproverCore
import CoreImage
import SwiftUI

/// The Manage tab: everything the command line can show and change, from this Mac.
/// Every change asks for Touch ID, and the system prompt names the change.
struct ManageView: View {
    @EnvironmentObject var control: ControlModel

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                if control.pairings.count > 1 {
                    Picker("Computer", selection: $control.pairingID) {
                        ForEach(control.pairings) { pairing in
                            Text(verbatim: pairing.isThisMac ? "This Mac" : pairing.brokerID).tag(Optional(pairing.id))
                        }
                    }
                    .labelsHidden()
                    .padding(.bottom, 6)
                }
                ForEach(ControlModel.Section.allCases) { section in
                    Button {
                        control.section = section
                    } label: {
                        Label(section.title, systemImage: section.symbol)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.vertical, 5)
                            .padding(.horizontal, 8)
                            .background(control.section == section ? Color.accentColor.opacity(0.18) : Color.clear)
                            .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                }
                Spacer()
            }
            .frame(width: 160)
            .padding(8)
            Divider()
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text(control.section.title).font(.title2).bold()
                    Spacer()
                    if control.busy { ProgressView().controlSize(.small) }
                    Button("Refresh") { control.refresh() }.disabled(control.busy || control.pairing == nil)
                }
                .padding(.bottom, 8)
                if control.pairing == nil {
                    Text("Pair this Mac with a computer first, under Computers.").foregroundColor(.secondary)
                    Spacer()
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            switch control.section {
                            case .overview: OverviewSection()
                            case .vault: VaultSection()
                            case .sites: SitesSection()
                            case .devices: DevicesSection()
                            case .activity: ActivitySection()
                            case .chrome: ChromeSection()
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if !control.message.isEmpty {
                    Divider()
                    Text(verbatim: control.message)
                        .font(.callout).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 6)
                }
            }
            .padding(12)
        }
        .onAppear {
            // Opening Manage used to show empty sections until Refresh was pressed.
            if control.pairing != nil && control.status == nil && !control.busy { control.refresh() }
        }
        .onChange(of: control.section) { _ in control.refresh() }
        .onChange(of: control.pairingID) { _ in control.refresh() }
    }
}

// MARK: Small pieces

/// A value from the broker as plain text. Never styled, never a link.
func shown(_ value: JSON?) -> String {
    guard let value else { return "" }
    switch value {
    case .null: return "none"
    case .bool(let b): return b ? "yes" : "no"
    case .int(let i): return String(i)
    case .string(let s): return String(s.prefix(300))
    case .array(let items): return items.map { shown($0) }.joined(separator: ", ")
    case .object(let fields):
        return fields.keys.sorted().map { "\($0)=\(shown(fields[$0]))" }.joined(separator: " ")
    }
}

func when(_ value: JSON?) -> String {
    guard let seconds = value?.intValue, seconds > 0 else { return "never" }
    return Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
}

struct Row: View {
    let label: String
    let value: String
    var warn = false

    var body: some View {
        HStack(alignment: .top) {
            Text(label).foregroundColor(.secondary).frame(width: 150, alignment: .leading)
            Text(verbatim: value).foregroundColor(warn ? .orange : .primary).textSelection(.enabled)
            Spacer()
        }
    }
}

struct Card<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            content
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(8)
    }
}

// MARK: Overview

struct OverviewSection: View {
    @EnvironmentObject var control: ControlModel

    var body: some View {
        let status = control.status
        let health = control.health
        let locked = status?["lockout"]?["locked"]?.boolValue == true
        Card(title: "Broker") {
            Row(label: "Version", value: shown(status?["version"]))
            Row(label: "Isolation", value: shown(status?["isolation"]), warn: status?["isolation"]?.stringValue == "same-user")
            Row(label: "Broker id", value: shown(status?["broker_id"]))
            Row(label: "Approvers", value: shown(status?["devices"]))
            Row(label: "Stored accounts", value: shown(status?["accounts"]))
            Row(label: "Standing approvals", value: shown(status?["standing_grants"]))
            Row(
                label: "Audit log", value: status?["audit"]?["intact"]?.boolValue == false ? "ALTERED" : "intact, \(shown(status?["audit"]?["entries"])) entries",
                warn: status?["audit"]?["intact"]?.boolValue == false)
        }
        Card(title: "Reaching your approvers") {
            Row(label: "Relay", value: shown(health?["relay"]?["url"]))
            Row(label: "Relay answering", value: shown(health?["relay"]?["up"]), warn: health?["relay"]?["up"]?.boolValue == false)
            Row(
                label: "Push", value: (health?["relay"]?["push"]?.arrayValue?.isEmpty ?? true) ? "off: requests wait until the app is opened" : shown(health?["relay"]?["push"]),
                warn: health?["relay"]?["push"]?.arrayValue?.isEmpty ?? true)
            Row(label: "Tailscale", value: health?["tailscale"]?["found"]?.boolValue == true ? "installed" : "not found here")
            if let funnel = health?["tailscale"]?["funnel"]?.boolValue {
                Row(label: "Funnel", value: funnel ? "ON: the relay is on the public internet" : "off", warn: funnel)
            }
            Row(label: "Agent's browser", value: shown(health?["daemon"]?["browser"]))
            Row(label: "Waiting for you", value: shown(health?["waiting_approvals"]))
        }
        Card(title: "Stop the agent") {
            if locked {
                Text("Locked until \(when(status?["lockout"]?["until"])). Every sign-in is refused, and the agent cannot browse.")
                    .foregroundColor(.orange)
                Button("Unlock…") { control.unlock() }.disabled(control.busy)
            } else {
                Text("Ends every standing approval and open session now, and refuses every sign-in until the time is up.")
                    .foregroundColor(.secondary)
                HStack {
                    ForEach([1, 8, 24, 168], id: \.self) { hours in
                        Button(hours < 24 ? "\(hours) h" : "\(hours / 24) d") { control.lock(hours: hours) }
                    }
                }
                .disabled(control.busy)
            }
        }
        Card(title: "This Mac's isolation (doctor)") {
            Text("Runs `agent-auth doctor` as you, which checks what an agent running as you could reach.")
                .foregroundColor(.secondary)
            Button("Run doctor") { control.runDoctor() }.disabled(control.busy)
            if !control.doctor.isEmpty {
                Text(verbatim: control.doctor).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            }
        }
    }
}

// MARK: Vault

struct VaultSection: View {
    @EnvironmentObject var control: ControlModel
    @State private var url = ""
    @State private var label = ""
    @State private var username = ""
    @State private var password = ""
    @State private var totp = ""
    @State private var filter = ""

    /// The accounts whose site or name contains what was typed. All of them when nothing was.
    private var matching: [JSON] {
        let wanted = filter.trimmingCharacters(in: .whitespaces).lowercased()
        if wanted.isEmpty { return control.accounts }
        return control.accounts.filter { account in
            (account["origin"]?.stringValue ?? "").lowercased().contains(wanted)
                || (account["label"]?.stringValue ?? "").lowercased().contains(wanted)
        }
    }

    var body: some View {
        Card(title: "Add or replace a login") {
            Text("Sealed to this computer's broker for this one request, then to your approvers. It is never shown again.")
                .font(.callout).foregroundColor(.secondary)
            TextField("Site address, e.g. https://github.com/login", text: $url)
            TextField("Account name shown on your phone (default)", text: $label)
            TextField("Username", text: $username)
            SecureField("Password", text: $password)
            SecureField("Authenticator seed or otpauth:// link (optional)", text: $totp)
            HStack {
                Button("Store with Touch ID…") {
                    control.saveLogin(url: url, label: label, username: username, password: password, totp: totp)
                    password = ""
                    totp = ""
                }
                .disabled(url.isEmpty || (password.isEmpty && totp.isEmpty) || control.busy)
                Spacer()
            }
            Text("Passkeys for the agent: run `agent-auth passkey add <url>` in Terminal, which opens the site for you.")
                .font(.caption).foregroundColor(.secondary)
        }
        ImportCard()
        if control.accounts.isEmpty {
            Text("The vault is empty.").foregroundColor(.secondary)
        }
        if control.accounts.count > 8 {
            let shownCount = matching.count
            TextField("Filter \(control.accounts.count) accounts by site or name", text: $filter)
                .textFieldStyle(.roundedBorder)
            if !filter.isEmpty {
                Text(verbatim: "\(shownCount) of \(control.accounts.count)").font(.caption).foregroundColor(.secondary)
            }
        }
        // Lazy: with hundreds of imported logins, building every row at once froze the window.
        LazyVStack(alignment: .leading, spacing: 12) {
            ForEach(Array(matching.enumerated()), id: \.offset) { _, account in
                AccountRow(account: account)
            }
        }
    }
}

struct AccountRow: View {
    @EnvironmentObject var control: ControlModel
    let account: JSON

    static func holders(_ items: [JSON]) -> Set<String> {
        var names = Set<String>()
        for item in items {
            for approver in item["approvers"]?.arrayValue ?? [] {
                if let name = approver["name"]?.stringValue ?? approver["device_id"]?.stringValue { names.insert(name) }
            }
        }
        return names
    }

    static func describe(_ item: JSON) -> String {
        var text = shown(item["kind"])
        if let rp = item["rp_id"] { text += " for " + shown(rp) }
        if item["enclave"]?.boolValue == true { text += " (held in an approver's Secure Enclave)" }
        return text + ", added " + when(item["created"])
    }

    var body: some View {
        let origin = account["origin"]?.stringValue ?? ""
        let label = account["label"]?.stringValue ?? ""
        let items = account["items"]?.arrayValue ?? []
        let holders = Self.holders(items)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(verbatim: origin).bold()
                Text(verbatim: "[\(label)]").foregroundColor(.secondary)
                if account["blocked"]?.boolValue == true { Text("blocked").foregroundColor(.orange) }
                Spacer()
                Menu("Remove") {
                    ForEach((account["methods"]?.arrayValue ?? []).compactMap(\.stringValue), id: \.self) { kind in
                        Button("The \(kind)…") { control.removeFromVault(origin: origin, label: label, kind: kind) }
                    }
                    Divider()
                    Button("Everything for this account…") { control.removeFromVault(origin: origin, label: label, kind: nil) }
                }
                .fixedSize()
                .disabled(control.busy)
            }
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                Text(verbatim: Self.describe(item)).font(.callout)
            }
            Text(verbatim: "Can unlock: \(holders.isEmpty ? "nobody paired now" : holders.sorted().joined(separator: ", "))")
                .font(.caption).foregroundColor(holders.isEmpty ? .orange : .secondary)
        }
        .padding(8)
        .background(Color.secondary.opacity(0.06))
        .cornerRadius(6)
    }
}

// MARK: Sites

struct SitesSection: View {
    @EnvironmentObject var control: ControlModel
    @State private var selected: String? = nil
    @State private var editingDefault = true
    @State private var newSite = ""

    var body: some View {
        let policy = control.policy
        let sites = policy?["sites"]?.arrayValue ?? []
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Button("Defaults (every site)") { editingDefault = true; selected = nil }
                    .buttonStyle(.link)
                ForEach(sites.compactMap { $0["origin"]?.stringValue }, id: \.self) { origin in
                    let site = sites.first { $0["origin"]?.stringValue == origin }
                    Button {
                        editingDefault = false
                        selected = origin
                    } label: {
                        HStack {
                            Text(verbatim: origin).lineLimit(1)
                            if site?["effective"]?["blocked"]?.boolValue == true { Text("blocked").foregroundColor(.orange) }
                            if site?["custom"]?.boolValue == true { Text("•").foregroundColor(.accentColor) }
                        }
                    }
                    .buttonStyle(.link)
                }
                HStack {
                    TextField("Add a site", text: $newSite).frame(width: 150)
                    Button("Add") {
                        editingDefault = false
                        selected = newSite.contains("://") ? newSite : "https://" + newSite
                        newSite = ""
                    }
                    .disabled(newSite.isEmpty)
                }
                Text("• has its own rules").font(.caption).foregroundColor(.secondary)
            }
            .frame(width: 220, alignment: .leading)
            Divider()
            if let policy {
                if editingDefault {
                    SiteEditor(origin: nil, effective: policy["default"]?["effective"] ?? .object([:]), policy: policy)
                        .id("default")
                } else if let selected {
                    let site = sites.first { $0["origin"]?.stringValue == selected }
                    SiteEditor(
                        origin: selected, effective: site?["effective"] ?? policy["default"]?["effective"] ?? .object([:]),
                        policy: policy, custom: site?["custom"]?.boolValue == true
                    )
                    .id(selected)
                }
            } else {
                Text("Loading…").foregroundColor(.secondary)
            }
        }
    }
}

struct SiteEditor: View {
    @EnvironmentObject var control: ControlModel
    let origin: String?
    let effective: JSON
    let policy: JSON
    var custom = false

    @State private var approval: String
    @State private var ttlMinutes: Int
    @State private var methods: Set<String>
    @State private var approvers: Set<String>
    @State private var sameMachine: Bool
    @State private var browser: [String: Bool]

    static let browserSettings = ["fill_in_browser", "agent_fill", "agent_session"]

    static func explain(_ key: String) -> String {
        switch key {
        case "fill_in_browser": return "This login may be used in your own Chrome, each time after an approval"
        case "agent_fill": return "The agent may ask for that fill (not only you)"
        case "agent_session": return "The agent may ask to sign your Chrome in with a session"
        default: return key
        }
    }

    init(origin: String?, effective: JSON, policy: JSON, custom: Bool = false) {
        self.origin = origin
        self.effective = effective
        self.policy = policy
        self.custom = custom
        _approval = State(initialValue: effective["approval"]?.stringValue ?? "always")
        _ttlMinutes = State(initialValue: Int((effective["max_grant_ttl_s"]?.intValue ?? 3600) / 60))
        _methods = State(initialValue: Set((effective["methods"]?.arrayValue ?? []).compactMap(\.stringValue)))
        _approvers = State(initialValue: Set((effective["approvers"]?.arrayValue ?? []).compactMap(\.stringValue)))
        _sameMachine = State(initialValue: effective["same_machine"]?.boolValue ?? false)
        var flags: [String: Bool] = [:]
        for key in Self.browserSettings { if let value = effective[key]?.boolValue { flags[key] = value } }
        _browser = State(initialValue: flags)
    }

    /// Only what was changed is written, so the rest keeps following the defaults.
    private var changes: [String: JSON] {
        var set: [String: JSON] = [:]
        if approval != effective["approval"]?.stringValue { set["approval"] = .string(approval) }
        if Int64(ttlMinutes * 60) != effective["max_grant_ttl_s"]?.intValue { set["max_grant_ttl"] = .string("\(ttlMinutes)m") }
        if methods != Set((effective["methods"]?.arrayValue ?? []).compactMap(\.stringValue)) {
            set["methods"] = .array(methods.sorted().map(JSON.string))
        }
        if approvers != Set((effective["approvers"]?.arrayValue ?? []).compactMap(\.stringValue)) {
            set["approvers"] = .array(approvers.sorted().map(JSON.string))
        }
        if sameMachine != (effective["same_machine"]?.boolValue ?? false) { set["same_machine"] = .bool(sameMachine) }
        for (key, value) in browser where value != effective[key]?.boolValue { set[key] = .bool(value) }
        return set
    }

    var body: some View {
        let allMethods = (policy["methods"]?.arrayValue ?? []).compactMap(\.stringValue)
        let kinds = (policy["approver_kinds"]?.arrayValue ?? []).compactMap(\.stringValue)
        let blocked = effective["blocked"]?.boolValue == true
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: origin ?? "Defaults for every site").font(.headline)
            if let origin {
                HStack {
                    Toggle(
                        "Never let the agent ask for this site",
                        isOn: Binding(get: { blocked }, set: { control.setBlocked(origin, $0) }))
                    Spacer()
                }
            }
            Picker("Approval", selection: $approval) {
                Text("Ask every time").tag("always")
                Text("Ask, and allow a timed approval").tag("grant")
                Text("Never ask (no stored secret used)").tag("never")
            }
            Stepper("Longest timed approval: \(ttlMinutes) min", value: $ttlMinutes, in: 5...480, step: 5)
                .disabled(approval != "grant")
            Text("Methods the broker may use").font(.subheadline)
            ForEach(allMethods, id: \.self) { method in
                Toggle(method, isOn: Binding(get: { methods.contains(method) }, set: { on in if on { methods.insert(method) } else { methods.remove(method) } }))
            }
            Text("Who may approve").font(.subheadline)
            ForEach(kinds, id: \.self) { kind in
                Toggle(kind == "mac" ? "A Mac approver" : "A phone", isOn: Binding(get: { approvers.contains(kind) }, set: { on in if on { approvers.insert(kind) } else { approvers.remove(kind) } }))
            }
            Toggle("Allow the approver app on the same computer as the agent", isOn: $sameMachine)
            if sameMachine {
                Text("Weaker: approving on the computer the agent runs on is no longer a separate device.")
                    .font(.caption).foregroundColor(.orange)
            }
            ForEach(Self.browserSettings.filter { browser[$0] != nil }, id: \.self) { key in
                Toggle(Self.explain(key), isOn: Binding(get: { browser[key] ?? false }, set: { browser[key] = $0 }))
            }
            Text("Narrowing who may approve does not re-seal what is already stored; it stops those approvers being asked.")
                .font(.caption).foregroundColor(.secondary)
            HStack {
                Button("Save with Touch ID…") { control.saveSite(origin, set: changes, unset: []) }
                    .disabled(changes.isEmpty || approvers.isEmpty || control.busy)
                if let origin, custom {
                    Button("Use the defaults…") { control.resetSite(origin) }.disabled(control.busy)
                }
            }
        }
    }
}

// MARK: Devices

struct DevicesSection: View {
    @EnvironmentObject var control: ControlModel
    @State private var renaming: String? = nil
    @State private var newName = ""

    var body: some View {
        Card(title: "Pair a new approver") {
            Text("Shows a code for the agent-auth app on a phone or another Mac to scan. A new device then needs the vault keys from one that has them.")
                .font(.callout).foregroundColor(.secondary)
            Button("Start pairing…") { control.startPairing() }.disabled(control.busy)
            if let link = control.pairingLink {
                if let image = PairingCode.image(for: link) {
                    Image(nsImage: image).interpolation(.none).resizable().frame(width: 220, height: 220)
                }
                Text("Valid for 5 minutes. Show it only to the device you are pairing.").font(.caption).foregroundColor(.secondary)
                Button("Hide code") { control.pairingLink = nil }
            }
        }
        ForEach(Array(control.devices.enumerated()), id: \.offset) { _, device in
            let id = device["device_id"]?.stringValue ?? ""
            let name = device["name"]?.stringValue ?? id
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Image(systemName: device["kind"]?.stringValue == "mac" ? "laptopcomputer" : "iphone")
                    if renaming == id {
                        TextField("Name", text: $newName).frame(width: 200)
                        Button("Save…") {
                            control.rename(id, to: newName)
                            renaming = nil
                        }
                        .disabled(newName.isEmpty)
                        Button("Cancel") { renaming = nil }
                    } else {
                        Text(verbatim: name).bold()
                        if device["is_you"]?.boolValue == true { Text("this app").foregroundColor(.secondary) }
                        if device["pending"]?.boolValue == true {
                            Text("not confirmed yet: a phone must sign for it").foregroundColor(.orange)
                        }
                    }
                    Spacer()
                    Menu("Actions") {
                        Button("Rename") {
                            renaming = id
                            newName = name
                        }
                        Button("Give it the vault keys…") { control.grantKeys(id, name: name) }
                        Divider()
                        Button("Remove this approver…") { control.unpair(id, name: name) }
                    }
                    .fixedSize()
                    .disabled(control.busy)
                }
                Text(verbatim: shown(device["kind"]) + ", paired " + when(device["paired_at"]))
                    .font(.callout).foregroundColor(.secondary)
            }
            .padding(8)
            .background(Color.secondary.opacity(0.06))
            .cornerRadius(6)
        }
    }
}

enum PairingCode {
    static func image(for link: String) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(link.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let drawn = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 4, y: 4)) else { return nil }
        let representation = NSCIImageRep(ciImage: drawn)
        let image = NSImage(size: representation.size)
        image.addRepresentation(representation)
        return image
    }
}

// MARK: Activity

struct ActivitySection: View {
    @EnvironmentObject var control: ControlModel

    var body: some View {
        Card(title: "Waiting for an approver") {
            if control.waiting.isEmpty && control.handoffs.isEmpty {
                Text("Nothing.").foregroundColor(.secondary)
            }
            ForEach(Array(control.waiting.enumerated()), id: \.offset) { _, item in
                Text(verbatim: "\(shown(item["origin"])) [\(shown(item["account"]))]: \(shown(item["methods"])), \(shown(item["seconds_left"])) s left")
            }
            ForEach(control.handoffs, id: \.self) { name in
                Text(verbatim: "Signing in by hand on a phone: session \(name)")
            }
        }
        Card(title: "The agent's browser sessions") {
            if control.agentSessions.isEmpty { Text("None.").foregroundColor(.secondary) }
            ForEach(Array(control.agentSessions.enumerated()), id: \.offset) { _, session in
                let name = session["name"]?.stringValue ?? ""
                HStack {
                    Text(verbatim: name).bold()
                    Text(verbatim: shown(session["url"])).foregroundColor(.secondary).lineLimit(1)
                    if session["open"]?.boolValue == true { Text("open").foregroundColor(.green) }
                    Spacer()
                    Button("Sign out…") { control.endSession(name) }.disabled(control.busy)
                }
            }
        }
        Card(title: "Standing approvals") {
            if control.grants.isEmpty { Text("None. Every login will ask.").foregroundColor(.secondary) }
            ForEach(Array(control.grants.enumerated()), id: \.offset) { _, grant in
                HStack {
                    Text(verbatim: "\(shown(grant["origin"])) [\(shown(grant["account"]))]: \(shown(grant["methods"])), about \(max(1, (grant["seconds_left"]?.intValue ?? 0) / 60)) min left")
                    Spacer()
                    Button("End…") { control.endGrants(origin: grant["origin"]?.stringValue) }.disabled(control.busy)
                }
            }
            if !control.grants.isEmpty {
                Button("End all…") { control.endGrants(origin: nil) }.disabled(control.busy)
            }
        }
        Card(title: "Audit log") {
            HStack {
                TextField("Event starts with (e.g. approval.)", text: $control.auditEvent)
                TextField("Site (exact origin)", text: $control.auditOrigin)
                Button("Filter") { control.run("Could not load the log") { try await control.loadAudit(reset: true) } }
            }
            HStack {
                Button("Verify the chain") { control.verifyAudit() }
                if let check = control.auditCheck {
                    Text(verbatim: check).foregroundColor(check.hasPrefix("Intact") ? .green : .red)
                }
            }
            ForEach(Array(control.audit.enumerated()), id: \.offset) { _, entry in
                let rest = (entry.objectValue ?? [:]).filter { !["ts", "event", "index", "hash"].contains($0.key) }
                HStack(alignment: .top) {
                    Text(when(entry["ts"])).font(.caption).foregroundColor(.secondary).frame(width: 130, alignment: .leading)
                    Text(verbatim: shown(entry["event"])).font(.caption).bold().frame(width: 170, alignment: .leading)
                    Text(verbatim: shown(.object(rest))).font(.caption).lineLimit(2)
                }
            }
            if control.auditNext != nil {
                Button("Older…") { control.run("Could not load the log") { try await control.loadAudit(reset: false) } }
            }
        }
    }
}

// MARK: Chrome

struct ChromeSection: View {
    @EnvironmentObject var control: ControlModel

    var body: some View {
        let chrome = control.chrome
        Card(title: "Companion extension") {
            if chrome?["available"]?.boolValue == false {
                Text(verbatim: shown(chrome?["detail"])).foregroundColor(.secondary)
            } else if let fields = chrome?.objectValue {
                ForEach(fields.keys.sorted().filter { $0 != "available" }, id: \.self) { key in
                    Row(label: key.replacingOccurrences(of: "_", with: " "), value: shown(fields[key]))
                }
            }
        }
        Card(title: "Setting it up") {
            Text(
                "1. In Chrome, open chrome://extensions, turn on Developer mode and choose Load unpacked: the "
                    + "chrome_extension folder inside the agent-auth install.\n"
                    + "2. Open the extension's options and link it: your phone approves the link.\n"
                    + "3. Turn on \"The Chrome extension may fill this login\" for each site under Sites.\n"
                    + "Details: docs/CHROME_EXTENSION.md."
            )
            .font(.callout)
            .textSelection(.enabled)
        }
    }
}
