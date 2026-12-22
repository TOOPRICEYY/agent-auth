import Foundation

/// Failures in words for the person, in one place, so the window never shows
/// "The operation couldn't be completed. (ApproverCore.… error 1.)".
/// Each reads on from "Not saved: ".
public enum Wording {
    public static func text(for error: Error) -> String {
        switch error {
        case let problem as Admin.Problem:
            switch problem {
            case .notFromBroker: return "the answer was not signed by the paired computer, so it was ignored"
            case .unreadable: return "the answer could not be read"
            case .refused(code: "owner_only", _):
                return "only the owner (the first approver paired with that computer) can do this"
            case .refused(code: "no_approver", let text):
                // The usual first run: the only approver so far is on the agent's own computer.
                return sentence(text)
                    + " An approver on the agent's own computer does not count by default: pair another device, or allow "
                    + "approving there in that site's rules under Sites"
            case .refused(_, let text): return text
            case .badInput(let text): return text
            }
        case let failure as AdminTransportFailure:
            let said =
                !failure.detail.isEmpty
                ? failure.detail
                : failure.status == 0 ? "the computer could not be reached" : "the computer answered \(failure.status)"
            return failure.mayHaveRun ? sentence(said) + " It may have been done all the same: refresh to see" : said
        case let failure as RelayClient.Failure:
            return text(forRelayStatus: failure.status)
        case let problem as Decide.Problem:
            switch problem {
            case .noReplyKey: return "the request has no key to seal the answer to; update agent-auth on that computer"
            case .missingPasskeyResult: return "the passkey could not be used"
            case .expired: return "the request expired before it was answered"
            }
        case is KeyUseCancelled:
            return "Touch ID was cancelled"
        case let failure as URLError:
            switch failure.code {
            case .timedOut: return "no answer in time"
            case .notConnectedToInternet, .networkConnectionLost: return "the network connection was lost"
            case .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost: return "the relay could not be reached"
            case .appTransportSecurityRequiresSecureConnection:
                return "macOS only lets this app use a relay with an https address"
            default: return failure.localizedDescription
            }
        default:
            return error.localizedDescription
        }
    }

    /// The same, ending like a sentence. Some of the computer's own messages already do.
    public static func sentence(_ text: String) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let last = trimmed.last, !".!?".contains(last) else { return trimmed }
        return trimmed + "."
    }

    /// What the relay's refusals mean to an approver.
    public static func text(forRelayStatus status: Int) -> String {
        switch status {
        case 0: return "the relay could not be used"
        case 401, 403: return "the relay no longer knows this pairing; pair with that computer again"
        case 404: return "the request has expired, or was already answered on another device"
        case 413: return "the message is too large for the relay"
        case 429: return "the relay is busy; try again in a moment"
        case 500...: return "the relay is not working right now (\(status))"
        default: return "the relay answered \(status)"
        }
    }
}
