import Foundation

/// The approver's side of the relay API (services/relay/README.md).
///
/// The relay is a mailbox and nothing more: it is not trusted with any secret
/// and nothing it returns is believed until a signature has been checked.
public struct RelayClient: Sendable {
    public struct Failure: Error, Equatable {
        public let status: Int
    }

    public struct Pending: Sendable {
        public let id: String
        public let envelope: JSON
    }

    let base: URL
    let mailbox: String
    let token: String
    let session: URLSession

    public init?(relay: String, mailbox: String, token: String) {
        guard let url = URL(string: relay), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
            mailbox.range(of: "^[A-Za-z0-9_-]{1,128}$", options: .regularExpression) != nil
        else { return nil }
        base = url
        self.mailbox = mailbox
        self.token = token
        // No cookies, no cache, no credential storage: every call stands alone.
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.httpCookieStorage = nil
        config.urlCache = nil
        session = URLSession(configuration: config)
    }

    private func call(_ method: String, _ path: String, body: JSON? = nil, query: [URLQueryItem] = [], timeout: TimeInterval? = nil)
        async throws -> Data
    {
        var url = base
        for part in ["v1", "mailboxes", mailbox] + path.split(separator: "/").map(String.init) {
            url.appendPathComponent(part)
        }
        if !query.isEmpty, var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            parts.queryItems = query
            url = parts.url ?? url
        }
        var request = URLRequest(url: url)
        if let timeout { request.timeoutInterval = timeout }
        request.httpMethod = method
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try body.canonicalData()
        }
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw Failure(status: status) }
        return data
    }

    public func sendPairing(_ message: JSON) async throws {
        _ = try await call("POST", "pairing", body: message)
    }

    public func pending() async throws -> [Pending] {
        let data = try await call("GET", "requests")
        // Anything unparseable is simply "nothing pending from a relay that is
        // misbehaving"; individual envelopes are judged by `Inbox.classify`.
        guard data.count <= 8 * 1024 * 1024, let body = try? JSON.parse(data), let items = body["requests"]?.arrayValue
        else { return [] }
        return items.compactMap { item in
            guard let id = item["id"]?.stringValue, let envelope = item["envelope"] else { return nil }
            return Pending(id: id, envelope: envelope)
        }
    }

    public func decide(requestID: String, signed: JSON) async throws {
        // The id came from a verified request, but it goes into a URL path, so
        // it is checked again here rather than trusted to be harmless.
        guard requestID.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else {
            throw Failure(status: 0)
        }
        _ = try await call("POST", "requests/\(requestID)/decision", body: .object(["envelope": signed]))
    }

    /// One admin call through the mailbox (protocol/ADMIN.md, "Relay transport"):
    /// leave it for the broker, then wait for its answer, which is handed out once.
    public func adminCall(_ envelope: JSON, callID: String, waitSeconds: Int) async throws -> JSON {
        guard callID.range(of: "^[A-Za-z0-9_-]{16,64}$", options: .regularExpression) != nil else {
            throw Failure(status: 0)
        }
        _ = try await call("POST", "admin", body: .object(["envelope": envelope]))
        let deadline = Date().addingTimeInterval(TimeInterval(waitSeconds))
        while Date() < deadline {
            let data = try await call(
                "GET", "admin/\(callID)/result", query: [URLQueryItem(name: "wait", value: "25")], timeout: 35)
            if data.isEmpty { continue }  // 204: not answered yet
            guard data.count <= 8 * 1024 * 1024, let body = try? JSON.parse(data), let answer = body["envelope"] else {
                throw Failure(status: 502)
            }
            return answer
        }
        throw Failure(status: 0)
    }
}
