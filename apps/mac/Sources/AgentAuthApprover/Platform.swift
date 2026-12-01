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

    static var computerName: String {
        String((Host.current().localizedName ?? "Mac").prefix(60))
    }

    static var supportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("agent-auth-approver", isDirectory: true)
    }
}
