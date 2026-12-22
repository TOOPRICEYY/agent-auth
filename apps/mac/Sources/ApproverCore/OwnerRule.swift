import Foundation

/// Who may change a site's rules. Twin of `_tightens` in `admin_api/mac_ops.py`.
///
/// Any approver may make a rule stricter; only the owner may loosen one. The
/// broker decides. The app asks the same question first only so that it does
/// not offer a change, and ask for a fingerprint, that will be refused.
public enum OwnerRule {
    private static let tightening: [String: JSON] = [
        "blocked": .bool(true), "fill_in_browser": .bool(false), "agent_fill": .bool(false),
        "agent_session": .bool(false), "manual_fill": .bool(false), "same_machine": .bool(false),
        "approval": .string("always"),
    ]

    /// `methodsNow`: the methods the rule being changed allows today.
    public static func tightens(set: [String: JSON], unset: [String], methodsNow: Set<String>) -> Bool {
        guard unset.isEmpty else { return false }
        return set.allSatisfy { key, value in
            if key == "methods" {
                guard let wanted = value.arrayValue else { return false }
                return wanted.allSatisfy { $0.stringValue.map(methodsNow.contains) ?? false }
            }
            return tightening[key] == value
        }
    }
}
