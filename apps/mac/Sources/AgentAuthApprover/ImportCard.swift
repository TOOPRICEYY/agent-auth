import AppKit
import ApproverCore
import SwiftUI

/// Importing passwords from a password manager's export, without the Terminal,
/// into the vault of the computer chosen in Manage.
@MainActor
final class ImportModel: ObservableObject {
    enum Stage: Equatable {
        case idle
        case needsPassword
        case preview(LocalImport.Preview)
        case done(LocalImport.Imported)
    }

    @Published var stage: Stage = .idle
    @Published var chosen: Set<String> = []
    @Published var notice = ""
    @Published var busy = false
    @Published private(set) var fileName = ""
    private(set) var file: URL?
    /// The export, kept in memory between the preview and the import, and wiped after.
    private var export = Data()
    private var password: String?
    /// Goes up with every fresh start, so an answer to an abandoned step is dropped.
    private var round = 0

    func pickFile(_ control: ControlModel) {
        let panel = NSOpenPanel()
        panel.title = "Choose a password export"
        panel.message = "A CSV, JSON, 1PUX or ZIP export from a browser or password manager."
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        reset()
        do {
            let size = (try url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= LocalImport.maxFileBytes else {
                notice = "That file is larger than any password export should be."
                return
            }
            export = try Data(contentsOf: url)
        } catch {
            notice = "The file could not be read: \(error.localizedDescription)"
            return
        }
        guard control.pairing?.route == .loopback || LocalImport.fitsRelay(bytes: export.count) else {
            wipe()
            notice =
                "That export is too large to send to another computer through the relay. Import it on that computer: "
                + "agent-auth vault import <file>"
            return
        }
        file = url
        fileName = url.lastPathComponent
        Task { await preview(control) }
    }

    func submitPassword(_ text: String, _ control: ControlModel) {
        password = text
        Task { await preview(control) }
    }

    /// Whether the file is still in memory with nothing shown for it: a cancelled or failed preview can be tried again.
    var canRetry: Bool { stage == .idle && !export.isEmpty }

    func preview(_ control: ControlModel) async {
        guard !busy else { return }
        let started = round
        busy = true
        defer { busy = false }
        notice = ""
        do {
            let outcome = try await ImportRunner.preview(control, export: export, password: password)
            guard started == round else { return }
            switch outcome {
            case .preview(let preview):
                stage = .preview(preview)
            case .needsPassword:
                if password != nil { notice = "That password did not open the export." }
                password = nil
                stage = .needsPassword
            case .failed(let said):
                notice = said
                // A wrong password for a protected export: ask again rather than start over.
                stage = password != nil && stage == .needsPassword ? .needsPassword : .idle
                password = nil
            case .imported:
                stage = .idle  // a preview never imports
            }
        } catch is KeyUseCancelled {
            notice = "Cancelled. The file was not sent."
        } catch {
            guard started == round else { return }
            notice = "The file was not read: \(Wording.sentence(Self.describe(error)))"
        }
    }

    func importChosen(_ control: ControlModel) async {
        guard !chosen.isEmpty, !busy else { return }
        guard control.pairing?.route == .loopback || LocalImport.fitsRelay(bytes: export.count, sites: chosen.count) else {
            notice = "That is too much to send through the relay at once. Tick fewer sites, or import it on that computer."
            return
        }
        let started = round
        busy = true
        defer { busy = false }
        notice = ""
        do {
            let outcome = try await ImportRunner.importSites(control, Array(chosen), export: export, password: password)
            guard started == round else { return }
            switch outcome {
            case .imported(let result):
                wipe()
                stage = .done(result)
                control.refresh(keeping: true)  // the list below now has more in it
            case .failed(let said):
                notice = "Nothing was imported. " + said
            case .needsPassword:
                notice = "Nothing was imported: the export's password was not accepted."
            case .preview:
                notice = "Nothing was imported."
            }
        } catch is KeyUseCancelled {
            notice = "Cancelled. Nothing was imported."
        } catch {
            // No answer is not the same as no import. Doing it again is safe: what is stored already is left alone.
            let unsure = (error as? AdminTransportFailure)?.mayHaveRun == true
            notice = unsure ? "The import may not have finished: \(Wording.sentence(Self.describe(error)))" : "Nothing was imported: \(Wording.sentence(Self.describe(error)))"
        }
    }

    func deleteExport() {
        guard let file else { return }
        do {
            try ExportFile.delete(file)
            notice = "Deleted \(file.lastPathComponent). Check for other copies (Downloads, iCloud Drive, the Trash)."
            self.file = nil
        } catch {
            notice = "The export could not be deleted. Delete it in Finder and empty the Trash."
        }
    }

    func reset() {
        wipe()
        round += 1
        stage = .idle
        chosen = []
        notice = ""
        file = nil
        fileName = ""
    }

    private func wipe() {
        export.resetBytes(in: 0..<export.count)
        export = Data()
        password = nil
    }

    private static func describe(_ error: Error) -> String {
        AppModel.describe(error)
    }
}

/// A card in Manage › Vault.
struct ImportCard: View {
    @EnvironmentObject var control: ControlModel
    @ObservedObject var importer: ImportModel
    @State private var password = ""
    @State private var confirming = false
    @State private var confirmingDelete = false
    @State private var filter = ""

    var body: some View {
        Card(title: "Import from a password manager") {
            Text(
                "Bring logins over from a Chrome, Edge, Firefox, Apple Passwords, 1Password or Bitwarden export, "
                    + "into the vault of the computer chosen above. You choose the sites: nothing is imported for a "
                    + "site you do not tick, because every imported site becomes one the agent can ask to sign in to "
                    + "(each sign-in still needs your approval). The file is sent sealed to that computer, which keeps "
                    + "it only for the one step; each login is sealed to your approvers as it is stored."
            )
            .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)

            HStack {
                Button("Choose an export…") { importer.pickFile(control) }.disabled(importer.busy || control.busy)
                if importer.canRetry {
                    Button("Try \(importer.fileName) again…") { Task { await importer.preview(control) } }.disabled(importer.busy)
                }
                if importer.stage != .idle || !importer.fileName.isEmpty {
                    Button("Start over") { importer.reset() }.disabled(importer.busy)
                }
                if importer.busy {
                    ProgressView().controlSize(.small)
                    if case .preview = importer.stage {
                        Text(verbatim: "Importing \(importer.chosen.count) site(s)…").font(.callout).foregroundColor(.secondary)
                    }
                }
                Spacer()
            }

            switch importer.stage {
            case .idle:
                EmptyView()
            case .needsPassword:
                Text(verbatim: "\(importer.fileName) is password-protected. Enter the password you set when exporting.")
                    .font(.callout)
                HStack {
                    SecureField("Export password", text: $password)
                    Button("Open with \(control.app.strengthLabel)…") {
                        let given = password
                        password = ""
                        importer.submitPassword(given, control)
                    }
                    .disabled(password.isEmpty || importer.busy)
                }
            case .preview(let preview):
                previewList(preview)
            case .done(let result):
                doneView(result)
            }

            if !importer.notice.isEmpty {
                Text(verbatim: importer.notice).font(.callout).foregroundColor(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private func previewList(_ preview: LocalImport.Preview) -> some View {
        Text(verbatim: "\(importer.fileName): \(preview.format), \(preview.sites.count) site(s). Usernames and passwords are not shown.")
            .font(.callout)
        if preview.sites.isEmpty {
            Text("Nothing in this file can be imported.").foregroundColor(.secondary)
        }
        if !preview.sites.isEmpty { sitePicker(preview.sites) }
        if !preview.skipped.isEmpty { leftOut(preview.skipped) }
        ForEach(preview.notes, id: \.self) { note in
            Text(verbatim: "Note: \(note)").font(.caption).foregroundColor(.secondary)
        }
        if preview.hasPasskeys {
            Text(
                "Passkeys in this file are copies of your own. Revoking the agent's copy means removing your passkey "
                    + "from the site, and a site that checks signature counters may see the two copies as a clone. "
                    + "Where a site allows several passkeys, giving the agent its own is safer."
            )
            .font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
        }
        Text("Logins already stored for the same site and username are left as they are.")
            .font(.caption).foregroundColor(.secondary)
        Button("Import \(importer.chosen.count) site(s)…") { confirming = true }
            .disabled(importer.chosen.isEmpty || importer.busy)
            .confirmationDialog(
                "Import logins for \(importer.chosen.count) site(s)?", isPresented: $confirming, titleVisibility: .visible
            ) {
                Button("Import with \(control.app.strengthLabel)") { Task { await importer.importChosen(control) } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(verbatim: Self.listed(importer.chosen.sorted()))
            }
    }

    private func leftOut(_ skipped: [LocalImport.Skipped]) -> some View {
        DisclosureGroup("Not importable (\(skipped.reduce(0) { $0 + $1.count }))") {
            ForEach(skipped, id: \.reason) { skip in
                Text(verbatim: "\(skip.count) × \(skip.reason): \(skip.origins.prefix(8).joined(separator: ", "))"
                    + (skip.origins.count > 8 ? " and \(skip.origins.count - 8) more" : ""))
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private func doneView(_ result: LocalImport.Imported) -> some View {
        Text(
            "Imported \(result.passwords) password(s), \(result.totps) authenticator seed(s) and \(result.passkeys) "
                + "passkey(s) for \(result.sites.count) site(s); \(result.alreadyStored) already stored and left as "
                + "they were. Your other linked computers receive them on their next sync."
        )
        .fixedSize(horizontal: false, vertical: true)
        if let others = result.notChosen, others > 0 {
            Text("\(others) other site(s) in the file were not ticked and were not imported.").foregroundColor(.orange)
        }
        if !result.leftOut.isEmpty { leftOut(result.leftOut) }
        if let total = result.storedLogins {
            Text("That computer's vault now holds \(total) login(s).").font(.callout).foregroundColor(.secondary)
        }
        if importer.file != nil {
            Divider()
            Text("Delete the export").font(.headline)
            Text(
                "The file holds every password in plain text. Delete it now. Copies may remain where this app cannot "
                    + "reach: the Downloads folder if you saved it twice, iCloud Drive if Desktop or Documents sync, "
                    + "Time Machine and local snapshots, and the Trash. On this Mac's SSD, overwriting before deleting "
                    + "is best effort only."
            )
            .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            Button("Delete \(importer.fileName)…") { confirmingDelete = true }
                .confirmationDialog(
                    "Overwrite and delete \(importer.fileName)?", isPresented: $confirmingDelete, titleVisibility: .visible
                ) {
                    Button("Delete", role: .destructive) { importer.deleteExport() }
                    Button("Keep it", role: .cancel) {}
                } message: {
                    Text("It is not moved to the Trash. This cannot be undone.")
                }
        }
    }

    /// Hundreds of sites: a lazy, scrolling list with a filter and bulk selection,
    /// so a large export (one had 673 sites) stays quick to show and to pick from.
    @ViewBuilder
    private func sitePicker(_ sites: [LocalImport.Site]) -> some View {
        let shown = Self.matching(sites, filter)
        HStack {
            TextField("Filter sites", text: $filter).textFieldStyle(.roundedBorder).frame(maxWidth: 260)
            Button(filter.isEmpty ? "Select all" : "Select \(shown.count) shown") {
                importer.chosen.formUnion(shown.map(\.origin))
            }
            .disabled(importer.busy)
            Button(filter.isEmpty ? "Select none" : "Unselect shown") {
                if filter.isEmpty { importer.chosen.removeAll() } else { importer.chosen.subtract(shown.map(\.origin)) }
            }
            .disabled(importer.busy)
            Spacer()
            Text(verbatim: "\(importer.chosen.count) of \(sites.count) selected").font(.callout).foregroundColor(.secondary)
        }
        List(shown) { site in
            Toggle(isOn: Binding(
                get: { importer.chosen.contains(site.origin) },
                set: { on in
                    if on { importer.chosen.insert(site.origin) } else { importer.chosen.remove(site.origin) }
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: site.origin)
                    Text(verbatim: Self.summary(site)).font(.caption).foregroundColor(.secondary)
                }
            }
            .disabled(importer.busy)
        }
        .frame(height: min(CGFloat(max(shown.count, 1)) * 44 + 8, 360))
        .listStyle(.bordered(alternatesRowBackgrounds: true))
        if shown.isEmpty {
            Text(verbatim: "No site matches “\(filter)”.").font(.callout).foregroundColor(.secondary)
        }
    }

    /// Sites whose address contains the filter (case-insensitive). All of them for an empty filter.
    static func matching(_ sites: [LocalImport.Site], _ filter: String) -> [LocalImport.Site] {
        let needle = filter.trimmingCharacters(in: .whitespaces).lowercased()
        return needle.isEmpty ? sites : sites.filter { $0.origin.lowercased().contains(needle) }
    }

    /// The confirmation's list: a dialog cannot show hundreds of lines.
    static func listed(_ origins: [String], limit: Int = 12) -> String {
        let head = origins.prefix(limit).joined(separator: "\n")
        return origins.count > limit ? head + "\nand \(origins.count - limit) more" : head
    }

    static func summary(_ site: LocalImport.Site) -> String {
        var parts = ["\(site.accounts) account(s)"]
        if site.passwords > 0 { parts.append("\(site.passwords) password(s)") }
        if site.totps > 0 { parts.append("\(site.totps) authenticator seed(s)") }
        if site.passkeys > 0 { parts.append("\(site.passkeys) passkey(s)") }
        if let already = site.alreadyStored, already > 0 { parts.append("\(already) already stored") }
        return parts.joined(separator: " · ")
    }
}
