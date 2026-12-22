import Foundation

/// A typed site address as the origin the computer uses. Twin of `origin_of` in `policy/engine.py`.
public enum SiteAddress {
    /// `scheme://host[:port]`: lower case, no default port, no path. `https`
    /// is assumed when no scheme was typed. nil for anything that is not a
    /// plain web address, including a name outside ASCII: the computer writes
    /// those in their `xn--` form, and an entry that never matches is worse
    /// than none.
    public static func origin(from typed: String) -> String? {
        let text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        let full = text.contains("://") ? text : "https://" + text
        guard let marker = full.range(of: "://") else { return nil }
        let scheme = full[..<marker.lowerBound].lowercased()
        guard scheme == "https" || scheme == "http" else { return nil }
        // Read by hand: URLComponents turns `xn--` names back into their
        // Unicode form on some versions of macOS and not on others.
        var host = full[marker.upperBound...].prefix { !"/?#".contains($0) }.lowercased()
        var port = ""
        if let colon = host.lastIndex(of: ":") {
            port = String(host[host.index(after: colon)...])
            host = String(host[..<colon])
        }
        while host.hasSuffix(".") { host.removeLast() }
        let label = "[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
        guard host.range(of: "^\(label)(\\.\(label))*$", options: .regularExpression) != nil else { return nil }
        if port.isEmpty { return "\(scheme)://\(host)" }
        guard port.allSatisfy({ ("0"..."9").contains($0) }), let number = Int(port), (1...65535).contains(number) else { return nil }
        return number == (scheme == "https" ? 443 : 80) ? "\(scheme)://\(host)" : "\(scheme)://\(host):\(number)"
    }
}
