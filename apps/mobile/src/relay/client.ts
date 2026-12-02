import type { PairingDevice } from "@/pairing/offer";
import type { PendingEnvelope, SignedDecision, SignedFillDecision, SignedHandoffDecision, SignedSessionDecision, SignedTransferDecision } from "@/protocol/types";

/** The relay answered, and the answer was no. Unlike a dropped connection, this means it did not take the message. */
export class RelayRefused extends Error {
  constructor(readonly status: number) {
    super(`relay answered ${status}`);
  }
}

/** The relay did not answer at all: no network, Tailscale off, or it took too long. */
export class RelayUnreachable extends Error {
  constructor(readonly host: string) {
    super(`Could not reach the relay at ${host}`);
  }
}

// A request that is not a long poll should be quick. Without a limit, a relay
// that is down holds the screen until the system gives up, about a minute.
const TIMEOUT_MS = 10_000;

/** The phone's side of the relay API (services/relay/README.md). */
export class RelayClient {
  constructor(
    private readonly baseUrl: string,
    private readonly mailbox: string,
    private readonly deviceToken: string,
  ) {}

  /** `waitS` is how long the relay itself may hold the request open (a long poll). */
  private async call(method: string, path: string, body?: unknown, allow404 = false, waitS = 0): Promise<Response> {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), TIMEOUT_MS + waitS * 1000);
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl.replace(/\/$/, "")}/v1/mailboxes/${this.mailbox}${path}`, {
        method,
        headers: { Authorization: `Bearer ${this.deviceToken}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: abort.signal,
      });
    } catch {
      throw new RelayUnreachable(this.baseUrl.replace(/^https?:\/\//, "").replace(/\/.*$/, ""));
    } finally {
      clearTimeout(timer);
    }
    if (!response.ok && !(allow404 && response.status === 404)) throw new RelayRefused(response.status);
    return response;
  }

  async sendPairing(message: PairingDevice & { proof: string }): Promise<void> {
    await this.call("POST", "/pairing", message);
  }

  /** The ids the relay still holds for this phone. Unverified: use it only to notice that one is gone. */
  async pendingIds(): Promise<string[]> {
    return (await this.pending())
      .map((item) => (item.envelope as { request?: { id?: unknown } } | null)?.request?.id)
      .filter((id): id is string => typeof id === "string");
  }

  async setPushTarget(provider: "apns" | "apns-sandbox" | "expo" | "ntfy" | "none", target: string): Promise<void> {
    await this.call("PUT", "/push-target", { provider, target });
  }

  async pending(): Promise<PendingEnvelope[]> {
    const response = await this.call("GET", "/requests");
    return ((await response.json()) as { requests: PendingEnvelope[] }).requests;
  }

  /** Queue a signed admin call (protocol/ADMIN.md). Throws RelayRefused(404) on a relay without the admin channel. */
  async postAdmin(envelope: unknown): Promise<void> {
    await this.call("POST", "/admin", { envelope });
  }

  /** Long-poll for an admin result. Null when none came within `waitS`. */
  async adminResult(callId: string, waitS: number): Promise<unknown | null> {
    const response = await this.call("GET", `/admin/${encodeURIComponent(callId)}/result?wait=${waitS}`, undefined, false, waitS);
    if (response.status === 204) return null;
    return ((await response.json()) as { envelope: unknown }).envelope;
  }

  async decide(requestId: string, signed: SignedDecision | SignedTransferDecision | SignedFillDecision | SignedSessionDecision | SignedHandoffDecision): Promise<void> {
    await this.call("POST", `/requests/${encodeURIComponent(requestId)}/decision`, { envelope: signed });
  }

  /**
   * The newest picture after `after`, null if none yet, or "ended" once the
   * computer has closed the stream. Holds the request open up to `waitS`.
   */
  async streamDown(streamId: string, after: number, waitS = 20): Promise<{ seq: number; data: string } | null | "ended"> {
    const r = await this.call("GET", `/streams/${encodeURIComponent(streamId)}/down?after=${after}&wait=${waitS}`, undefined, true, waitS);
    if (r.status === 404) return "ended";
    if (r.status === 204) return null;
    return (await r.json()) as { seq: number; data: string };
  }

  async streamUp(streamId: string, message: { seq: number; data: string }): Promise<void> {
    await this.call("POST", `/streams/${encodeURIComponent(streamId)}/up`, message);
  }
}
