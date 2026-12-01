import ApproverCore
import Foundation

/// Runs `vault.import` on the computer chosen in Manage, through the signed admin channel.
///
/// Each call is signed by this Mac's Secure Enclave key after Touch ID, with
/// the step named in the prompt; the export and its password travel sealed
/// to the broker's transport key, never in the clear and never on a command line.
@MainActor
enum ImportRunner {
    static func preview(_ control: ControlModel, export: Data, password: String?) async throws -> LocalImport.Outcome {
        try await call(
            control, sites: nil, export: export, password: password,
            reason: "send a password export to agent-auth to list its sites (nothing is stored yet)")
    }

    static func importSites(
        _ control: ControlModel, _ sites: [String], export: Data, password: String?
    ) async throws -> LocalImport.Outcome {
        try await call(
            control, sites: sites, export: export, password: password,
            reason: "import logins for \(sites.count) site(s) into agent-auth")
    }

    private static func call(
        _ control: ControlModel, sites: [String]?, export: Data, password: String?, reason: String
    ) async throws -> LocalImport.Outcome {
        do {
            let answer = try await control.write(
                "vault.import", LocalImport.arguments(sites: sites),
                secrets: LocalImport.secrets(export: export, password: password), reason: reason)
            return LocalImport.outcome(fromAnswer: answer)
        } catch Admin.Problem.refused(let code, let message) {
            if code == "needs_password" { return .needsPassword }
            if code == "unknown_op" || code == "unavailable" {
                return .failed("That computer's agent-auth is too old to import. Update it, or use `agent-auth vault import` there.")
            }
            return .failed(String(message.prefix(400)))
        } catch let failure as AdminTransportFailure where failure.status == 413 {
            return .failed(
                "The export is too large to send through the relay. Import it on that computer with `agent-auth vault import`.")
        }
    }
}

/// Deleting the export after an import. Best effort, and said to be so.
enum ExportFile {
    /// Overwrite the file's bytes with zeros, then delete it (not to the Trash).
    ///
    /// On an SSD with APFS, overwriting does not reliably reach the blocks that
    /// held the old data, and snapshots, Time Machine or iCloud may keep copies.
    /// The app says so before doing this.
    static func delete(_ url: URL) throws {
        if let handle = try? FileHandle(forWritingTo: url) {
            let size = (try? handle.seekToEnd()) ?? 0
            try? handle.seek(toOffset: 0)
            var left = size
            let zeros = Data(count: 64 * 1024)
            while left > 0 {
                let chunk = min(UInt64(zeros.count), left)
                try? handle.write(contentsOf: zeros.prefix(Int(chunk)))
                left -= chunk
            }
            try? handle.synchronize()
            try? handle.close()
        }
        try FileManager.default.removeItem(at: url)
    }
}
