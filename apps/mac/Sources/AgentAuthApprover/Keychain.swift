import Foundation
import Security

/// Small generic-password store for the three things this app keeps in the
/// keychain: the two Secure Enclave key blobs and this Mac's device id.
///
/// The blobs are not the private keys. They are handles that only this Mac's
/// Secure Enclave can turn into a key, and only after Touch ID. Keeping them
/// in the keychain adds a second fence: another program has to get past the
/// keychain's own access check before it can even ask the Enclave.
enum Keychain {
    static let service = "dev.agent-auth.approver"

    enum Place: String {
        /// The modern keychain, where items are tied to this app's code
        /// signature. Needs a build signed with a development team.
        case protected = "protected keychain"
        /// The login keychain. Works for any build; macOS asks for the login
        /// password if a different program tries to read the item.
        case login = "login keychain"
    }

    struct Failure: Error {
        let status: OSStatus
    }

    private static func base(_ account: String, _ place: Place) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if place == .protected { query[kSecUseDataProtectionKeychain as String] = true }
        return query
    }

    static func read(_ account: String) -> (data: Data, place: Place)? {
        for place in [Place.protected, Place.login] {
            var query = base(account, place)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            if SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data {
                return (data, place)
            }
        }
        return nil
    }

    /// Adds a new item. Refuses to replace one: these items may be the only
    /// handle to keys that vault entries are sealed to.
    @discardableResult
    static func add(_ account: String, _ data: Data) throws -> Place {
        var last: OSStatus = errSecSuccess
        for place in [Place.protected, Place.login] {
            var query = base(account, place)
            query[kSecValueData as String] = data
            if place == .protected {
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                query[kSecAttrSynchronizable as String] = false  // never to iCloud
            }
            last = SecItemAdd(query as CFDictionary, nil)
            if last == errSecSuccess { return place }
            if last == errSecDuplicateItem { break }
        }
        throw Failure(status: last)
    }

    static func delete(_ account: String) {
        for place in [Place.protected, Place.login] {
            SecItemDelete(base(account, place) as CFDictionary)
        }
    }
}
