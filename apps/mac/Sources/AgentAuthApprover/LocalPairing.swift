import ApproverCore
import Foundation

/// Starting a pairing with the agent-auth on this Mac, from the app.
enum LocalPairing {
    static let configDirectory = "/etc/agent-auth"

    enum Failure: Error {
        case notInstalled
        case untrusted
        case cancelled
        case failed(String)
    }

    /// Where `agent-auth` is when it was installed for this user alone.
    private static var sameUserCandidates: [String] {
        [
            NSHomeDirectory() + "/.local/bin/agent-auth",
            "/opt/homebrew/bin/agent-auth",
            "/usr/local/bin/agent-auth",
        ]
    }

    /// Whether this build can start a pairing by itself, and there is an agent-auth here to start it with.
    static var isAvailable: Bool {
        if Platform.isSandboxed { return false }
        do {
            _ = try broker()
            return true
        } catch Failure.notInstalled {
            return false
        } catch {
            return true  // there is one, and trying it says what is wrong with it
        }
    }

    static func broker() throws -> LocalBroker {
        let files = FileManager.default
        let config = configDirectory + "/client.json"
        if files.fileExists(atPath: config) {
            func owner(_ attributes: [FileAttributeKey: Any]) -> UInt32 {
                (attributes[.ownerAccountID] as? NSNumber)?.uint32Value ?? UInt32.max
            }
            func permissions(_ attributes: [FileAttributeKey: Any]) -> UInt16 {
                (attributes[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o777
            }
            guard let file = try? files.attributesOfItem(atPath: config),
                let directory = try? files.attributesOfItem(atPath: configDirectory),
                let data = files.contents(atPath: config)
            else { throw Failure.untrusted }
            do {
                return try LocalBroker.fromInstalledConfig(
                    data, ownerUID: owner(file), permissions: permissions(file), directoryOwnerUID: owner(directory),
                    directoryPermissions: permissions(directory))
            } catch {
                throw Failure.untrusted
            }
        }
        if let binary = sameUserCandidates.first(where: { files.isExecutableFile(atPath: $0) }) {
            return .sameUser(binary: binary)
        }
        throw Failure.notInstalled
    }

    /// Runs `agent-auth pair --start` and returns the link it prints. In
    /// separate-user mode macOS asks for an administrator's password first.
    static func start() async throws -> String {
        let (executable, arguments) = try broker().command
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executable)
                process.arguments = arguments
                process.currentDirectoryURL = URL(fileURLWithPath: "/")
                let output = Pipe()
                let errors = Pipe()
                process.standardOutput = output
                process.standardError = errors
                process.standardInput = FileHandle.nullDevice
                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: Failure.failed(error.localizedDescription))
                    return
                }
                let printed = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                let complaint = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                process.waitUntilExit()
                if let link = LocalBroker.link(inOutput: printed) {
                    continuation.resume(returning: link)
                } else if complaint.contains("-128") {  // the person pressed Cancel in the password dialog
                    continuation.resume(throwing: Failure.cancelled)
                } else {
                    // What agent-auth said (for example that the relay is not set up). Never the link.
                    let said = (printed + " " + complaint).trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(throwing: Failure.failed(String(said.prefix(400))))
                }
            }
        }
    }
}
