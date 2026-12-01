import Foundation

/// How to ask the agent-auth on this Mac to start a pairing.
///
/// Starting a pairing is an administrator's act: it is the first step to a new
/// approver. This app runs as the login user, the same user as the agent, so
/// it must not be able to do that on its own say-so. It runs the same command
/// a person would type, `agent-auth pair`, through the same gate:
///
///   * separate-user mode: as the broker's account, which takes an
///     administrator's password (macOS asks in its own dialog);
///   * ordinary mode: directly. There the agent could run it too, which is
///     what that mode already means.
public enum LocalBroker: Equatable {
    case separateUser(serviceUser: String, binary: String)
    case sameUser(binary: String)

    public enum Problem: Error, Equatable {
        /// The installed configuration could have been written by someone other than root.
        case untrustedConfig
        case damagedConfig
        /// A name or path with characters that have no business in a command line.
        case unsafeValue
    }

    private static let plain = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-")

    /// Letters, digits and `_ . / -` only. Nothing else is ever put into a command.
    public static func isPlain(_ text: String) -> Bool {
        !text.isEmpty && text.allSatisfy { plain.contains($0) }
    }

    /// Reads `/etc/agent-auth/client.json`. It names a program that will be run
    /// with an administrator's rights, so it is believed only if root owns it
    /// and its directory and nobody else can write to either.
    public static func fromInstalledConfig(
        _ data: Data, ownerUID: UInt32, permissions: UInt16, directoryOwnerUID: UInt32, directoryPermissions: UInt16
    ) throws -> LocalBroker {
        guard ownerUID == 0, directoryOwnerUID == 0, permissions & 0o022 == 0, directoryPermissions & 0o022 == 0 else {
            throw Problem.untrustedConfig
        }
        guard let body = try? JSON.parse(data), let user = body["service_user"]?.stringValue,
            let binary = body["binary"]?.stringValue
        else { throw Problem.damagedConfig }
        guard isPlain(user), !user.contains("/"), !user.hasPrefix("-"), isPlain(binary), binary.hasPrefix("/"),
            !binary.contains("..")
        else { throw Problem.unsafeValue }
        return .separateUser(serviceUser: user, binary: binary)
    }

    public var needsAdministrator: Bool {
        if case .separateUser = self { return true }
        return false
    }

    /// The program to run and its arguments. It prints the pairing link and returns.
    public var command: (executable: String, arguments: [String]) {
        switch self {
        case .sameUser(let binary):
            return (binary, ["pair", "--start"])
        case .separateUser(let user, let binary):
            // Both values passed `isPlain`, so they need no quoting here.
            let shell = "/usr/bin/sudo -H -u \(user) \(binary) pair --start"
            let script =
                "do shell script \"\(shell)\" with prompt "
                + "\"agent-auth wants to start pairing a new approver with this Mac.\" with administrator privileges"
            return ("/usr/bin/osascript", ["-e", script])
        }
    }

    /// The pairing link in what the command printed, if there is exactly that.
    public static func link(inOutput output: String) -> String? {
        let lines = output.split(whereSeparator: { $0 == "\n" || $0 == "\r" }).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard let line = lines.first(where: { $0.hasPrefix(PairingOffer.prefix) }) else { return nil }
        return (try? PairingOffer(link: line)) == nil ? nil : line
    }
}
