import Foundation

/// Unpadded base64url, as used for every key, signature and box on the wire.
public enum B64U {
    public struct Invalid: Error {}

    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ text: String) throws -> Data {
        var body = Substring(text)
        while body.hasSuffix("=") { body = body.dropLast() }
        // Foundation's decoder is lenient about stray characters; this is not.
        for scalar in body.unicodeScalars {
            let ok = (scalar >= "A" && scalar <= "Z") || (scalar >= "a" && scalar <= "z")
                || (scalar >= "0" && scalar <= "9") || scalar == "-" || scalar == "_"
            if !ok { throw Invalid() }
        }
        if body.count % 4 == 1 { throw Invalid() }
        var standard = body.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        guard let data = Data(base64Encoded: standard) else { throw Invalid() }
        return data
    }
}
