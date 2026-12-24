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
// The list is asked for often and is safe to ask for twice, so a silent
// connection is given up sooner and the question put again on another.
const FIRST_TRY_MS = 5_000;
// How long one answer is tried for while nothing gets through.
const DECIDE_FOR_MS = 60_000;

interface Call {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}
interface Reply {
  status: number;
  text: string;
}

async function viaFetch(call: Call, signal: AbortSignal): Promise<Reply> {
  const response = await fetch(call.url, { method: call.method, headers: call.headers, body: call.body, signal });
  return { status: response.status, text: await response.text() };
}

function viaXhr(call: Call, signal: AbortSignal): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const fail = () => reject(new TypeError("network"));
    xhr.onload = () => resolve({ status: xhr.status, text: xhr.responseText });
    xhr.onerror = fail;
    xhr.onabort = fail;
    signal.addEventListener("abort", () => xhr.abort());
    xhr.open(call.method, call.url);
    for (const [name, value] of Object.entries(call.headers)) xhr.setRequestHeader(name, value);
    xhr.send(call.body);
  });
}

// Relays whose connection last fell silent under fetch. iOS keeps one
// connection per relay open and puts every new call on it, also after the
// network under it has changed and nothing comes back. There, fetch (Expo's)
// and XMLHttpRequest (React Native's) hold separate URLSessions, so changing
// from one to the other is a fresh connection.
const useXhr = new Set<string>();

/** One call and its whole reply, on whichever connection to this relay last worked. */
async function exchange(relay: string, call: Call, limitMs: number): Promise<Reply> {
  const xhr = useXhr.has(relay) && typeof XMLHttpRequest !== "undefined";
  const abort = new AbortController();
  // The reply's body is inside the limit too: a connection can stall half way through it.
  const timer = setTimeout(() => {
    if (xhr) useXhr.delete(relay);
    else useXhr.add(relay);
    abort.abort();
  }, limitMs);
  try {
    return await (xhr ? viaXhr : viaFetch)(call, abort.signal);
  } finally {
    clearTimeout(timer);
  }
}

/** The phone's side of the relay API (services/relay/README.md). */
export class RelayClient {
  constructor(
    private readonly baseUrl: string,
    private readonly mailbox: string,
    private readonly deviceToken: string,
  ) {}

  /** `waitS` is how long the relay itself may hold the request open (a long poll). */
  private async call(method: string, path: string, body?: unknown, allow404 = false, waitS = 0, limitMs = TIMEOUT_MS): Promise<{ status: number; json: () => unknown }> {
    const url = `${this.baseUrl.replace(/\/$/, "")}/v1/mailboxes/${this.mailbox}${path}`;
    const headers = { Authorization: `Bearer ${this.deviceToken}`, "Content-Type": "application/json" };
    const text = body === undefined ? undefined : JSON.stringify(body);
    const started = Date.now();
    let reply: Reply;
    try {
      reply = await exchange(this.baseUrl, { method, url, headers, body: text }, limitMs + waitS * 1000);
    } catch {
      throw new RelayUnreachable(this.baseUrl.replace(/^https?:\/\//, "").replace(/\/.*$/, ""), Date.now() - started > 1500);
    }
    const ok = reply.status >= 200 && reply.status < 300;
    if (!ok && !(allow404 && reply.status === 404)) throw new RelayRefused(reply.status);
    return { status: reply.status, json: () => JSON.parse(reply.text) as unknown };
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

  /**
   * With `held`, the relay may keep the question open for `waitS` until it lists something else than `seen`.
   * An older relay does not know that and answers at once.
   */
  async pending(held?: { waitS: number; seen: string[] }): Promise<PendingEnvelope[]> {
    const path = held ? `/requests?wait=${held.waitS}&seen=${held.seen.map(encodeURIComponent).join(",")}` : "/requests";
    const ask = (limitMs?: number) => this.call("GET", path, undefined, false, held?.waitS, limitMs);
    const response = await ask(FIRST_TRY_MS).catch((e: unknown) => {
      if (e instanceof RelayUnreachable) return ask();
      throw e;
    });
    return ((response.json()) as { requests: PendingEnvelope[] }).requests;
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
    return ((response.json()) as { envelope?: unknown }).envelope ?? null;
  }

  /** Long-poll for an admin result. Null when none came within `waitS`. */
  async adminResult(callId: string, waitS: number): Promise<unknown | null> {
    const response = await this.call("GET", `/admin/${encodeURIComponent(callId)}/result?wait=${waitS}`, undefined, false, waitS);
    if (response.status === 204) return null;
    return ((response.json()) as { envelope: unknown }).envelope;
  }

  /**
   * Send one signed answer, again and again while the relay cannot be reached,
   * for about a minute and never past `expiresAt`: a phone moving between
   * networks can be cut off for that long. The computer takes the first copy
   * that counts and ignores the rest.
   */
  async decide(requestId: string, signed: SignedDecision | SignedTransferDecision | SignedFillDecision | SignedSessionDecision | SignedHandoffDecision, expiresAt = Infinity): Promise<void> {
    let maybeSent = false;
    // Counted in time spent trying, not by the clock: iOS can suspend the app in between.
    let spent = 0;
    for (let attempt = 0; ; attempt++) {
      const started = Date.now();
      try {
        await this.call("POST", `/requests/${encodeURIComponent(requestId)}/decision`, { envelope: signed });
        return;
      } catch (e) {
        if (maybeSent && e instanceof RelayRefused && e.status < 500) throw new RelayUnsure();
        if (!(e instanceof RelayUnreachable) && !(e instanceof RelayRefused && e.status >= 500)) throw e;
        maybeSent ||= e instanceof RelayRefused || e.mayHaveArrived;
        const pause = Math.min(700 * 2 ** attempt, 3000);
        spent += Math.min(Date.now() - started, TIMEOUT_MS) + pause;
        if (spent >= DECIDE_FOR_MS || Date.now() + pause >= expiresAt * 1000) {
          throw e instanceof RelayUnreachable ? new RelayUnreachable(e.host, maybeSent) : e;
        }
        await new Promise((r) => setTimeout(r, pause));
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
    return (r.json()) as { seq: number; data: string };
  }

  async streamUp(streamId: string, message: { seq: number; data: string }): Promise<void> {
    await this.call("POST", `/streams/${encodeURIComponent(streamId)}/up`, message);
  }
}
