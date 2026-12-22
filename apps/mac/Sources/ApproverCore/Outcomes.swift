import Foundation

/// What became of requests that have left the screen.
///
/// Without this a request simply disappears, and the person cannot tell "my
/// approval went through" from "it expired" or "the phone got there first".
/// Fed only with verified requests, so everything here is safe to show.
public struct Outcomes: Equatable, Sendable {
    public enum Ending: Equatable, Sendable {
        case approved
        case denied
        case expired
        /// Withdrawn by the computer before its time was up.
        case answeredElsewhere
        /// This Mac answered and the computer asked again, so it did not count the answer.
        case notAccepted
        /// This Mac answered, but the connection dropped before the relay confirmed it, and the request has since gone.
        case unconfirmed
    }

    public struct Entry: Equatable, Identifiable, Sendable {
        public let id: String
        public let origin: String
        public let account: String
        public internal(set) var ending: Ending
        public internal(set) var at: Int64
    }

    /// Newest first.
    public private(set) var entries: [Entry] = []
    private var answered: [String: Int64] = [:]
    private var unconfirmed: [String: Int64] = [:]
    static let kept = 5
    /// A list asked for sooner than this after an answer may have crossed it on the way.
    static let settle: Int64 = 5

    public init() {}

    /// Answered from here, so not to be shown again even while the relay still lists it.
    public func isAnswered(_ id: String) -> Bool { answered[id] != nil }

    public mutating func answered(_ request: ApprovalRequest, id: String, verdict: Verdict, now: Int64) {
        answered[id] = now
        unconfirmed[id] = nil
        add(request, id: id, verdict == .approve ? .approved : .denied, now)
    }

    /// An answer that may not have arrived. The request stays on screen while the relay lists it.
    public mutating func unconfirmed(id: String, now: Int64) { unconfirmed[id] = now }

    /// Compares one computer's requests on screen with what its relay lists now.
    ///
    /// - `shown`: what was on screen for that computer, by id.
    /// - `listed`: ids of the verified, unexpired requests the relay just listed.
    /// - `askedAt`: when that list was asked for.
    public mutating func update(shown: [(id: String, request: ApprovalRequest)], listed: Set<String>, askedAt: Int64, now: Int64) {
        for item in shown where !listed.contains(item.id) && !isAnswered(item.id) {
            let ending: Ending =
                unconfirmed[item.id] != nil ? .unconfirmed : now >= item.request.expiresAt ? .expired : .answeredElsewhere
            add(item.request, id: item.id, ending, now)
        }
        // The relay hides a request once it holds an answer, and lists it again
        // only if the computer looked at that answer and passed over it.
        for index in entries.indices where listed.contains(entries[index].id) {
            guard let at = answered[entries[index].id], askedAt >= at + Self.settle else { continue }
            entries[index].ending = .notAccepted
        }
        // How long a request lives is the computer's setting, in minutes; nothing needs an id after a day.
        answered = answered.filter { now - $0.value < 86_400 }
        unconfirmed = unconfirmed.filter { now - $0.value < 86_400 }
    }

    private mutating func add(_ request: ApprovalRequest, id: String, _ ending: Ending, _ now: Int64) {
        entries.removeAll { $0.id == id }
        entries.insert(Entry(id: id, origin: request.origin, account: request.account, ending: ending, at: now), at: 0)
        if entries.count > Self.kept { entries.removeLast() }
    }
}
