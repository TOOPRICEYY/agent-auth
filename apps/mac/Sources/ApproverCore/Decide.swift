import Foundation

public enum Verdict: String, Sendable {
    case approve
    case deny
}

public struct Choice: Sendable {
    public var verdict: Verdict
    /// Seconds to keep approving the same thing without asking. 0 means this once.
    public var ttl: Int64
    /// A one-time code the person typed, for requests that want one.
    public var otp: String

    public init(verdict: Verdict, ttl: Int64 = 0, otp: String = "") {
        self.verdict = verdict
        self.ttl = ttl
        self.otp = otp
    }
}

public enum Decide {
    public enum Problem: Error, Equatable {
        /// The request has no key to seal the answer to.
        case noReplyKey
        /// A passkey request can only be approved with the Enclave's answer attached.
        case missingPasskeyResult
        /// Its time ran out, perhaps while the Touch ID prompt was up.
        case expired
    }

    /// Move each vault key this Mac holds from "sealed to me" to "sealed to
    /// this one request".
    ///
    /// The context for opening is built from the origin and account in the
    /// request, which are the ones on screen. A computer that shows one site
    /// while attaching another site's key gets nothing: that box was sealed
    /// under the other site's context and does not open here.
    static func releaseKeys(_ request: ApprovalRequest, deviceID: String, keys: UnlockedKeys) throws -> [JSON] {
        let mine = request.keys.filter { $0.deviceID == deviceID }
        if mine.isEmpty { return [] }
        if request.replyKey.isEmpty { throw Problem.noReplyKey }
        return try mine.map { wrapped in
            let info = try Sealed.vaultKeyInfo(origin: request.origin, account: request.account, item: wrapped.item)
            let itemKey = try Sealed.open(wrapped.box, info: info, keys: keys)
            let out = try Sealed.seal(
                to: request.replyKey, plaintext: itemKey,
                info: try Sealed.replyKeyInfo(requestID: request.id, item: wrapped.item))
            return .object(["item": .string(wrapped.item), "epk": .string(out.epk), "ct": .string(out.ct)])
        }
    }

    /// Build and sign the answer. Both approve and deny are signed, so both
    /// need the keys unlocked: a deny nobody signed would be a deny anyone
    /// could forge.
    public static func signedDecision(
        for request: ApprovalRequest, deviceID: String, choice: Choice, now: Int64, keys: UnlockedKeys,
        webauthn: JSON? = nil
    ) throws -> JSON {
        let approve = choice.verdict == .approve
        if now >= request.expiresAt { throw Problem.expired }
        if approve, request.webauthn != nil, webauthn == nil { throw Problem.missingPasskeyResult }
        let ttl = approve ? max(0, min(choice.ttl, request.maxTTL)) : 0
        var otp = JSON.null
        // Codes are pasted with a stray space or copied as "482 913".
        let code = choice.otp.filter { !$0.isWhitespace }
        if approve, request.wantsOTP, !code.isEmpty {
            if request.replyKey.isEmpty { throw Problem.noReplyKey }
            // Sealed so the relay, which carries this decision, cannot read the code.
            let box = try Sealed.seal(
                to: request.replyKey, plaintext: Data(code.utf8), info: try Sealed.otpInfo(requestID: request.id))
            otp = .object(["epk": .string(box.epk), "ct": .string(box.ct)])
        }
        let released = approve ? try releaseKeys(request, deviceID: deviceID, keys: keys) : []
        var fields: [String: JSON] = [
            "v": .int(1),
            "request_id": .string(request.id),
            // Binds the answer to these exact contents: the site, account and
            // methods the person just read, not merely a request id.
            "request_hash": .string(try request.hash()),
            "verdict": .string(choice.verdict.rawValue),
            "scope": .string(ttl > 0 ? "timed" : "once"),
            "ttl_s": .int(ttl),
            "device_id": .string(deviceID),
            "decided_at": .int(now),
            "keys": .array(released),
            // Always present, null when unused, to match the broker's serialisation.
            "otp": otp,
        ]
        // Enclave mode only; absent otherwise, because older brokers sign and hash without it.
        if approve, request.webauthn != nil, let webauthn { fields["webauthn"] = webauthn }
        let decision = JSON.object(fields)
        let signature = try keys.sign(try decision.canonicalData())
        return .object(["decision": decision, "sig": .string(B64U.encode(signature))])
    }

    /// Grant lengths to offer, never beyond what the computer's policy allows.
    public static func grantChoices(maxTTL: Int64) -> [GrantChoice] {
        [GrantChoice(label: "15 minutes", ttl: 900), GrantChoice(label: "1 hour", ttl: 3600), GrantChoice(label: "8 hours", ttl: 28800)]
            .filter { $0.ttl <= maxTTL }
    }
}

public struct GrantChoice: Hashable, Sendable {
    public let label: String
    public let ttl: Int64
}
