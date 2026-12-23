import ApproverCore
import Foundation
import IOKit

enum Platform {
    /// The hardware UUID macOS reports for this computer. The broker reads the
    /// same value (`ioreg`), and both hash it the same way.
    static func platformUUID() -> String {
        let entry = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard entry != 0 else { return "" }
        defer { IOObjectRelease(entry) }
        let value = IORegistryEntryCreateCFProperty(entry, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)?
            .takeRetainedValue()
        return value as? String ?? ""
    }

    static let machineID = Machine.fingerprint(ofPlatformUUID: platformUUID())

    /// A sandboxed build (one signed for real use) cannot run other programs
    /// usefully: whatever it starts is confined to this app's own sandbox, so
    /// `agent-auth` could not read its files and the administrator's prompt
    /// would be refused.
    static let isSandboxed = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil

    static var computerName: String {
        String((Host.current().localizedName ?? "Mac").prefix(60))
    }

    static var supportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("agent-auth-approver", isDirectory: true)
    }
}
