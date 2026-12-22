import Foundation

/// The approver's side of the relay API (services/relay/README.md).
///
/// The relay is a mailbox and nothing more: it is not trusted with any secret
/// and nothing it returns is believed until a signature has been checked.
public struct RelayClient: Sendable {
    public struct Failure: Error, Equatable {
        public let status: Int

        public init(status: Int) { self.status = status }
    }

    /// An answer went out and the relay's word that it took it never came back.
    public struct Unconfirmed: Error, Equatable {
        public init() {}
    }

    public struct Pending: Sendable {
        public let id: String
        public let envelope: JSON
    }

    let base: URL
    let mailbox: String
    let token: String

    /// One for the app's life. The app polls every few seconds and never
    /// stops, and a URLSession made per poll is never given back; sharing one
    /// also keeps the connection to the relay open between polls.
    private static let session: URLSession = {
        // No cookies, no cache, no credential storage: every call stands alone.
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.httpCookieStorage = nil
        config.urlCache = nil
        return URLSession(configuration: config)
    }()

    public init?(relay: String, mailbox: String, token: String) {
        guard let url = URL(string: relay), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
            mailbox.range(of: "^[A-Za-z0-9_-]{1,128}$", options: .regularExpression) != nil
        else { return nil }
        base = url
        self.mailbox = mailbox
        self.token = token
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
        let (data, response) = try await Self.session.data(for: request)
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
        try await Self.deliver {
            _ = try await call("POST", "requests/\(requestID)/decision", body: .object(["envelope": signed]))
        }
    }

    /// Sends one signed answer, again after a network hiccup: the computer
    /// takes the first copy it can use and ignores the rest.
    ///
    /// Throws `Unconfirmed` when any copy may have arrived without the relay's
    /// word for it, and otherwise the last failure, which means none did.
    static func deliver(pause: UInt64 = 500_000_000, _ send: () async throws -> Void) async throws {
        var mayHaveArrived = false
        for attempt in 0..<3 {
            do {
                return try await send()
            } catch {
                // A 404 after a lost reply settles nothing: the relay says the
                // same for a request that was used, one that ran out and one
                // that was answered elsewhere.
                mayHaveArrived = mayHaveArrived || Self.mayHaveArrived(error)
                guard attempt < 2, Self.isPassing(error) else { throw mayHaveArrived ? Unconfirmed() : error }
                try? await Task.sleep(nanoseconds: pause)
            }
        }
    }

    /// One admin call through the mailbox (protocol/ADMIN.md, "Relay transport"):
    /// leave it for the broker, then wait for its answer, which is handed out once.
    public func adminCall(_ envelope: JSON, callID: String, waitSeconds: Int) async throws -> JSON {
        guard callID.range(of: "^[A-Za-z0-9_-]{16,64}$", options: .regularExpression) != nil else {
            throw Failure(status: 0)
        }
        do {
            _ = try await call("POST", "admin", body: .object(["envelope": envelope]))
        } catch let failure as Failure {
            let detail =
                failure.status == 404
                ? "the relay is too old for admin calls; update it" : Wording.text(forRelayStatus: failure.status)
            throw AdminTransportFailure(status: failure.status, detail: detail, mayHaveRun: failure.status >= 500)
        } catch let error as URLError {
            throw AdminTransportFailure(
                status: 0, detail: Wording.text(for: error),
                mayHaveRun: [.timedOut, .networkConnectionLost].contains(error.code))
        }
        // From here on the computer may have acted on it, whatever happens to the answer.
        let deadline = Date().addingTimeInterval(TimeInterval(waitSeconds))
        while true {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else {
                throw AdminTransportFailure(
                    status: 0, detail: "no answer from the computer in time; is agent-auth running there?", mayHaveRun: true)
            }
            let wait = max(1, Int(min(25, left)))
            let data: Data
            do {
                data = try await call(
                    "GET", "admin/\(callID)/result", query: [URLQueryItem(name: "wait", value: String(wait))],
                    timeout: TimeInterval(wait + 10))
            } catch where Self.isPassing(error) {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                continue
            } catch let failure as Failure {
                // 404: the relay was restarted and no longer knows of the call.
                let detail = failure.status == 404 ? "the relay was restarted and lost the answer" : Wording.text(forRelayStatus: failure.status)
                throw AdminTransportFailure(status: failure.status, detail: detail, mayHaveRun: true)
            }
            if data.isEmpty { continue }  // 204: not answered yet
            guard data.count <= 8 * 1024 * 1024, let body = try? JSON.parse(data), let answer = body["envelope"] else {
                throw AdminTransportFailure(status: 502, detail: "the relay's answer could not be read", mayHaveRun: true)
            }
            return answer
        }
    }

    /// Trouble that is likely to be over in a moment: the connection, or the relay itself.
    /// Whether a message that failed this way can have reached the relay all the same.
    static func mayHaveArrived(_ error: Error) -> Bool {
        if let failure = error as? Failure { return failure.status >= 500 }
        guard let failure = error as? URLError else { return false }
        return ![
            .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed, .notConnectedToInternet, .secureConnectionFailed,
            .appTransportSecurityRequiresSecureConnection,
        ].contains(failure.code)
    }

    static func isPassing(_ error: Error) -> Bool {
        if let failure = error as? Failure { return failure.status >= 500 }
        guard let failure = error as? URLError else { return false }
        return [.timedOut, .networkConnectionLost, .cannotConnectToHost, .notConnectedToInternet, .dnsLookupFailed]
            .contains(failure.code)
    }
}
