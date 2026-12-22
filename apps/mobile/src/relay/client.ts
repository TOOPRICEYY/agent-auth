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
  constructor(
    readonly host: string,
    /** It was silent for a while rather than unreachable at once, so it may have taken the message. */
    readonly mayHaveArrived = false,
  ) {
    super(`Could not reach the relay at ${host}`);
  }
}

/**
 * An answer was sent, its reply was lost, and the next try was refused, most
 * often because the request was gone by then. The computer may have used the answer, or the request may have ended
 * without it. This phone cannot tell, so it must not say "Approved".
 */
export class RelayUnsure extends Error {
  constructor() {
    super("The connection dropped before the answer was confirmed.");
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
    const started = Date.now();
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl.replace(/\/$/, "")}/v1/mailboxes/${this.mailbox}${path}`, {
        method,
        headers: { Authorization: `Bearer ${this.deviceToken}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: abort.signal,
      });
    } catch {
      throw new RelayUnreachable(this.baseUrl.replace(/^https?:\/\//, "").replace(/\/.*$/, ""), Date.now() - started > 1500);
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

  /**
   * Queue a signed admin call (protocol/ADMIN.md) and wait up to `waitS` for
   * its result. Null when none came in time, or from a relay that does not
   * wait here: ask `adminResult`. Throws RelayRefused(404) on a relay without
   * the admin channel.
   */
  async postAdmin(envelope: unknown, waitS: number): Promise<unknown | null> {
    const response = await this.call("POST", `/admin?wait=${waitS}`, { envelope }, false, waitS);
    if (response.status !== 200) return null;
    return ((await response.json()) as { envelope?: unknown }).envelope ?? null;
  }

  /** Long-poll for an admin result. Null when none came within `waitS`. */
  async adminResult(callId: string, waitS: number): Promise<unknown | null> {
    const response = await this.call("GET", `/admin/${encodeURIComponent(callId)}/result?wait=${waitS}`, undefined, false, waitS);
    if (response.status === 204) return null;
    return ((await response.json()) as { envelope: unknown }).envelope;
  }

  async decide(requestId: string, signed: SignedDecision | SignedTransferDecision | SignedFillDecision | SignedSessionDecision | SignedHandoffDecision): Promise<void> {
    let maybeSent = false;
    // Sent again after a dropped connection: it is one signed answer, and the
    // computer takes the first copy that counts and ignores the rest.
    for (let attempt = 0; ; attempt++) {
      try {
        await this.call("POST", `/requests/${encodeURIComponent(requestId)}/decision`, { envelope: signed });
        return;
      } catch (e) {
        if (maybeSent && e instanceof RelayRefused && e.status < 500) throw new RelayUnsure();
        if (!(e instanceof RelayUnreachable) && !(e instanceof RelayRefused && e.status >= 500)) throw e;
        maybeSent ||= e instanceof RelayRefused || e.mayHaveArrived;
        if (attempt === 2) throw e instanceof RelayUnreachable ? new RelayUnreachable(e.host, maybeSent) : e;
        await new Promise((r) => setTimeout(r, 700));
      }
    }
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
