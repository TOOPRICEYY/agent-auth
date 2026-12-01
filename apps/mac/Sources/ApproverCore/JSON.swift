import Foundation

/// A JSON value restricted to what the protocol allows to be signed: strings,
/// integers, booleans, null, arrays and objects. No floats.
///
/// Requests are kept in this form, exactly as received, rather than decoded
/// into structs. A decision carries the hash of the request it answers, and
/// that hash must cover every field the computer signed, including any a newer
/// broker adds that this app does not know. A struct would silently drop those.
public enum JSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JSON])
    case object([String: JSON])

    public enum Problem: Error, Equatable {
        case syntax(Int)
        case floatsNotAllowed
        case integerOutOfRange
        case duplicateKey(String)
        case nonASCIIKey
        case tooDeep
    }

    /// Largest integer both JavaScript and Python agree on.
    static let maxSafeInteger: Int64 = 9_007_199_254_740_991

    // MARK: Reading

    public subscript(key: String) -> JSON? {
        if case .object(let fields) = self { return fields[key] }
        return nil
    }

    public var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    public var intValue: Int64? {
        if case .int(let value) = self { return value }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    public var arrayValue: [JSON]? {
        if case .array(let value) = self { return value }
        return nil
    }

    public var objectValue: [String: JSON]? {
        if case .object(let value) = self { return value }
        return nil
    }

    // MARK: Canonical form

    /// The bytes that get signed and hashed: keys sorted, no whitespace.
    /// Twin of `canonical.py` and `canonical.ts`; pinned by the test vectors.
    public func canonicalString() throws -> String {
        var out = ""
        try write(into: &out)
        return out
    }

    public func canonicalData() throws -> Data {
        Data(try canonicalString().utf8)
    }

    private func write(into out: inout String) throws {
        switch self {
        case .null:
            out += "null"
        case .bool(let value):
            out += value ? "true" : "false"
        case .int(let value):
            if value > JSON.maxSafeInteger || value < -JSON.maxSafeInteger { throw Problem.integerOutOfRange }
            out += String(value)
        case .string(let value):
            JSON.writeString(value, into: &out)
        case .array(let items):
            out += "["
            for (index, item) in items.enumerated() {
                if index > 0 { out += "," }
                try item.write(into: &out)
            }
            out += "]"
        case .object(let fields):
            out += "{"
            // Keys are ASCII only, so every ordering (bytes, code points,
            // UTF-16 units) is the same ordering.
            for key in fields.keys {
                for byte in key.utf8 where byte < 0x20 || byte > 0x7e { throw Problem.nonASCIIKey }
            }
            let keys = fields.keys.sorted { a, b in Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8)) }
            for (index, key) in keys.enumerated() {
                if index > 0 { out += "," }
                JSON.writeString(key, into: &out)
                out += ":"
                try fields[key]!.write(into: &out)
            }
            out += "}"
        }
    }

    /// Escapes exactly as JSON.stringify and Python's json.dumps(ensure_ascii=False)
    /// do: quote, backslash and control characters; everything else as itself.
    private static func writeString(_ value: String, into out: inout String) {
        out += "\""
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 0x22: out += "\\\""
            case 0x5c: out += "\\\\"
            case 0x08: out += "\\b"
            case 0x0c: out += "\\f"
            case 0x0a: out += "\\n"
            case 0x0d: out += "\\r"
            case 0x09: out += "\\t"
            case 0..<0x20:
                let hex = String(scalar.value, radix: 16)
                out += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out += "\""
    }

    // MARK: Parsing

    /// A strict parser written for this protocol rather than JSONSerialization,
    /// whose numbers arrive as NSNumber and cannot be told apart reliably
    /// (true, 1 and 1.0 blur). Here a float or a duplicate key is an error.
    public static func parse(_ data: Data) throws -> JSON {
        var parser = Parser(bytes: Array(data))
        parser.skipSpace()
        let value = try parser.value(depth: 0)
        parser.skipSpace()
        if parser.at != parser.bytes.count { throw Problem.syntax(parser.at) }
        return value
    }

    public static func parse(_ text: String) throws -> JSON {
        try parse(Data(text.utf8))
    }

    private struct Parser {
        let bytes: [UInt8]
        var at = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        var peek: UInt8? { at < bytes.count ? bytes[at] : nil }

        mutating func skipSpace() {
            while let byte = peek, byte == 0x20 || byte == 0x09 || byte == 0x0a || byte == 0x0d { at += 1 }
        }

        mutating func expect(_ word: String) throws {
            for byte in word.utf8 {
                guard peek == byte else { throw Problem.syntax(at) }
                at += 1
            }
        }

        mutating func value(depth: Int) throws -> JSON {
            if depth > 32 { throw Problem.tooDeep }
            guard let byte = peek else { throw Problem.syntax(at) }
            switch byte {
            case UInt8(ascii: "{"): return try object(depth: depth)
            case UInt8(ascii: "["): return try array(depth: depth)
            case UInt8(ascii: "\""): return .string(try string())
            case UInt8(ascii: "t"): try expect("true"); return .bool(true)
            case UInt8(ascii: "f"): try expect("false"); return .bool(false)
            case UInt8(ascii: "n"): try expect("null"); return .null
            default: return try number()
            }
        }

        mutating func object(depth: Int) throws -> JSON {
            at += 1
            var fields: [String: JSON] = [:]
            skipSpace()
            if peek == UInt8(ascii: "}") { at += 1; return .object(fields) }
            while true {
                skipSpace()
                guard peek == UInt8(ascii: "\"") else { throw Problem.syntax(at) }
                let key = try string()
                skipSpace()
                guard peek == UInt8(ascii: ":") else { throw Problem.syntax(at) }
                at += 1
                skipSpace()
                let item = try value(depth: depth + 1)
                if fields.updateValue(item, forKey: key) != nil { throw Problem.duplicateKey(key) }
                skipSpace()
                if peek == UInt8(ascii: ",") { at += 1; continue }
                if peek == UInt8(ascii: "}") { at += 1; return .object(fields) }
                throw Problem.syntax(at)
            }
        }

        mutating func array(depth: Int) throws -> JSON {
            at += 1
            var items: [JSON] = []
            skipSpace()
            if peek == UInt8(ascii: "]") { at += 1; return .array(items) }
            while true {
                skipSpace()
                items.append(try value(depth: depth + 1))
                skipSpace()
                if peek == UInt8(ascii: ",") { at += 1; continue }
                if peek == UInt8(ascii: "]") { at += 1; return .array(items) }
                throw Problem.syntax(at)
            }
        }

        mutating func number() throws -> JSON {
            let start = at
            if peek == UInt8(ascii: "-") { at += 1 }
            let digitsStart = at
            while let byte = peek, byte >= UInt8(ascii: "0"), byte <= UInt8(ascii: "9") { at += 1 }
            if at == digitsStart { throw Problem.syntax(start) }
            if at - digitsStart > 1, bytes[digitsStart] == UInt8(ascii: "0") { throw Problem.syntax(start) }
            if let byte = peek, byte == UInt8(ascii: ".") || byte == UInt8(ascii: "e") || byte == UInt8(ascii: "E") {
                throw Problem.floatsNotAllowed
            }
            guard at - start <= 17, let text = String(bytes: bytes[start..<at], encoding: .utf8), let value = Int64(text)
            else { throw Problem.integerOutOfRange }
            if value > JSON.maxSafeInteger || value < -JSON.maxSafeInteger { throw Problem.integerOutOfRange }
            return .int(value)
        }

        mutating func hex4() throws -> UInt32 {
            guard at + 4 <= bytes.count, let text = String(bytes: bytes[at..<at + 4], encoding: .utf8),
                text.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }),
                let value = UInt32(text, radix: 16)
            else { throw Problem.syntax(at) }
            at += 4
            return value
        }

        mutating func string() throws -> String {
            at += 1  // opening quote
            var scalars = String.UnicodeScalarView()
            var raw: [UInt8] = []  // literal UTF-8 run, validated when flushed

            func flush(_ raw: inout [UInt8], _ scalars: inout String.UnicodeScalarView, _ at: Int) throws {
                if raw.isEmpty { return }
                guard let text = String(bytes: raw, encoding: .utf8) else { throw Problem.syntax(at) }
                scalars.append(contentsOf: text.unicodeScalars)
                raw.removeAll(keepingCapacity: true)
            }

            while true {
                guard let byte = peek else { throw Problem.syntax(at) }
                at += 1
                if byte == UInt8(ascii: "\"") {
                    try flush(&raw, &scalars, at)
                    return String(scalars)
                }
                if byte < 0x20 { throw Problem.syntax(at - 1) }
                if byte != UInt8(ascii: "\\") {
                    raw.append(byte)
                    continue
                }
                try flush(&raw, &scalars, at)
                guard let escape = peek else { throw Problem.syntax(at) }
                at += 1
                switch escape {
                case UInt8(ascii: "\""): scalars.append("\"")
                case UInt8(ascii: "\\"): scalars.append("\\")
                case UInt8(ascii: "/"): scalars.append("/")
                case UInt8(ascii: "b"): scalars.append(Unicode.Scalar(UInt8(0x08)))
                case UInt8(ascii: "f"): scalars.append(Unicode.Scalar(UInt8(0x0c)))
                case UInt8(ascii: "n"): scalars.append("\n")
                case UInt8(ascii: "r"): scalars.append("\r")
                case UInt8(ascii: "t"): scalars.append("\t")
                case UInt8(ascii: "u"):
                    var code = try hex4()
                    if code >= 0xD800 && code <= 0xDBFF {
                        // First half of a surrogate pair; the second must follow.
                        guard peek == UInt8(ascii: "\\"), at + 1 < bytes.count, bytes[at + 1] == UInt8(ascii: "u")
                        else { throw Problem.syntax(at) }
                        at += 2
                        let low = try hex4()
                        guard low >= 0xDC00 && low <= 0xDFFF else { throw Problem.syntax(at) }
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    }
                    guard let scalar = Unicode.Scalar(code) else { throw Problem.syntax(at) }  // lone surrogate
                    scalars.append(scalar)
                default:
                    throw Problem.syntax(at - 1)
                }
            }
        }
    }
}
