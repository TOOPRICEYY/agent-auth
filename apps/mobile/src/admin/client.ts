import * as Crypto from "expo-crypto";

import { publicKeyOf } from "@/crypto/p256";
import { RelayClient, RelayRefused, RelayUnreachable } from "@/relay/client";
import { loadIdentity } from "@/storage/identity";
import { type Pairing, computerLabel, updatePairing } from "@/storage/pairingStore";

import { isCancelled } from "@/crypto/cancelled";

import {
  type AdminAnswer,
  type SignedAdminResult,
  buildCall,
  newSecretKey,
  openResult,
  openWith,
  signCall,
} from "./protocol";

/**
 * Talks to one paired computer's admin API through its relay.
 *
 * Reads: one Face ID opens a read session that delegates a key held only in
 * this process's memory, for 10 minutes. Reads are signed by it and their
 * results sealed to it, so looking around does not prompt every time.
 *
 * Writes: every change is signed with the device key itself, which costs a
 * Face ID prompt naming the change. The computer re-checks each one.
 */

// The longest the computer grants. Looking around then costs one Face ID per quarter of an hour.
const SESSION_S = 900;
// writeAll: how many calls one Face ID signs, and for how long they are good (the computer's limit).
const CALLS_PER_PROMPT = 12;
const CALLS_GOOD_FOR_S = 120;
const random = (n: number) => Crypto.getRandomBytes(n);

interface ReadSession {
  id: string;
  secret: Uint8Array;
  expiresAt: number;
  transportKey: string;
}

/** What `session.open` answers. */
interface Opened {
  session: string;
  expires_at: number;
  transport_key: string;
  computer?: string;
  you_are_owner?: boolean;
}

// Kept in memory only, per computer. Gone when the app is closed.
const sessions = new Map<string, ReadSession>();
// One Face ID at a time per computer: every read that needs a session while
// one is being opened waits for that same prompt instead of raising its own.
const opening = new Map<string, Promise<ReadSession>>();
// Computers where opening a session failed or Face ID was cancelled, with why.
// Reads that run by themselves (a screen appearing) do not prompt again for
// these; only something the person does (pull to refresh, a change) does.
// They are told the real reason: a relay that is down is not "Face ID was
// not completed".
const held = new Map<string, Error>();
// What each computer said when a session was opened. The transport key is the
// same for the life of the computer's install, so a change needs no read
// session of its own once it is known: one Face ID per change, not two.
const transportKeys = new Map<string, string>();
const owners = new Map<string, boolean>();

/** Opening a read session needs the person to ask for it (see `held`). */
export class NeedsUnlock extends Error {
  constructor() {
    super("Face ID was not completed. Pull down to try again.");
  }
}

export class AdminUnavailable extends Error {}
/** The computer did not answer a change in time. It may still have made it. */
export class AdminUnanswered extends AdminUnavailable {}
export class AdminRefused extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

/** What a change carries, or how to make it once the device key is unlocked. */
export type WriteArgs = Record<string, unknown> | ((sign: (obj: unknown) => string) => Record<string, unknown>);

async function deviceKey() {
  const identity = await loadIdentity();
  if (!identity) throw new AdminUnavailable("This phone has no keys yet. Pair it with a computer first.");
  return identity.key;
}

const now = () => Math.floor(Date.now() / 1000);

export class AdminClient {
  private readonly relay: RelayClient;

  constructor(readonly pairing: Pairing) {
    this.relay = new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);
  }

  /** Forget this computer's read session, e.g. after unpairing. */
  static forget(brokerId: string): void {
    sessions.delete(brokerId);
    transportKeys.delete(brokerId);
    owners.delete(brokerId);
    held.delete(brokerId);
  }

  /** End the read session only: the next read asks for Face ID again. */
  static endSession(brokerId: string): void {
    sessions.delete(brokerId);
  }

  /**
   * Whether this phone is the computer's first approver, the only one that may
   * loosen its rules. Undefined until the computer has said (or if it is too
   * old to say).
   */
  static ownerOf(brokerId: string): boolean | undefined {
    return owners.get(brokerId);
  }

  /**
   * A read. `interactive` is true when the person just did something (pulled
   * to refresh); false when a screen merely appeared. Without
   * it, a failed or cancelled Face ID is not asked for again on its own.
   */
  async read<T = Record<string, unknown>>(op: string, args: Record<string, unknown> = {}, interactive = true): Promise<T> {
    let session = await this.session(interactive);
    try {
      return await this.readWith<T>(session, op, args);
    } catch (e) {
      // The computer restarted (sessions live in its memory) or the session ran out: open a new one once.
      if (e instanceof AdminRefused && e.code === "session_expired") {
        if (sessions.get(this.pairing.brokerId) === session) sessions.delete(this.pairing.brokerId);
        session = await this.session(interactive);
        return this.readWith<T>(session, op, args);
      }
      throw e;
    }
  }

  /**
   * A change. `prompt` is what Face ID shows, e.g. "Unpair Gabriel's Mac".
   * `secrets` (vault.put) are sealed for this call only; the caller should zero them after.
   * `args` may be made inside that same Face ID, with the device key at hand, for a
   * change that carries something signed of its own (an update's approval).
   */
  async write<T = Record<string, unknown>>(
    prompt: string,
    op: string,
    args: WriteArgs = {},
    secrets?: Record<string, Uint8Array>,
  ): Promise<T> {
    const transportKey = transportKeys.get(this.pairing.brokerId) ?? (await this.session(true)).transportKey;
    const replySecret = newSecretKey(random);
    try {
      const build = (made: Record<string, unknown>) =>
        buildCall({
          op,
          args: made,
          brokerId: this.pairing.brokerId,
          deviceId: this.pairing.deviceId,
          transportKey,
          replyKey: publicKeyOf(replySecret),
          nowS: now(),
          random,
          secrets,
        });
      const ready = typeof args === "function" ? null : build(args);
      const signed = await (await deviceKey()).unlock(prompt, (k) => {
        const call = ready ?? build((args as (sign: (obj: unknown) => string) => Record<string, unknown>)((obj) => k.sign(obj)));
        return { call, sig: k.sign(call) };
      });
      return await this.exchange<T>(signed.call.id, signed, openWith(replySecret), true);
    } finally {
      replySecret.fill(0);
    }
  }

  /**
   * The same change in several parts, each small enough for the relay, under
   * one Face ID. Parts go one after another; `onAnswer` hears each as it is
   * done. Stops at the first that fails, and throws why.
   *
   * A signed call is good for two minutes. If the parts take longer, the ones
   * left are signed again, which asks for Face ID again.
   */
  async writeAll<T = Record<string, unknown>>(
    prompt: string,
    op: string,
    argsList: Record<string, unknown>[],
    onAnswer: (index: number, answer: T) => void,
  ): Promise<void> {
    const transportKey = transportKeys.get(this.pairing.brokerId) ?? (await this.session(true)).transportKey;
    for (let next = 0; next < argsList.length; ) {
      const replySecret = newSecretKey(random);
      try {
        const signedAt = now();
        const calls = argsList.slice(next, next + CALLS_PER_PROMPT).map((args) =>
          buildCall({
            op,
            args,
            brokerId: this.pairing.brokerId,
            deviceId: this.pairing.deviceId,
            transportKey,
            replyKey: publicKeyOf(replySecret),
            nowS: signedAt,
            lifetimeS: CALLS_GOOD_FOR_S,
            random,
          }),
        );
        const signed = await (await deviceKey()).unlock(prompt, (k) => calls.map((call) => ({ call, sig: k.sign(call) })));
        for (const [i, one] of signed.entries()) {
          if (i > 0 && now() - signedAt > CALLS_GOOD_FOR_S - 30) break;
          onAnswer(next, await this.exchange<T>(one.call.id, one, openWith(replySecret), true));
          next += 1;
        }
      } finally {
        replySecret.fill(0);
      }
    }
  }

  /**
   * Right after pairing: ask the computer whether it has recorded this phone,
   * and what the phone is to it. One Face ID, which also opens the read
   * session, so the computer's screens open without another.
   *
   * "unknown" is the computer saying it did not take the pairing. Throws when
   * it does not answer, or Face ID is cancelled: the pairing may still be good.
   */
  async greet(): Promise<"approver" | "waiting" | "unknown"> {
    try {
      const session = await this.openSession(5);
      sessions.set(this.pairing.brokerId, session);
      held.delete(this.pairing.brokerId);
      return "approver";
    } catch (e) {
      if (e instanceof AdminRefused && e.code === "not_confirmed") return "waiting";
      if (e instanceof AdminRefused && e.code === "unknown_device") return "unknown";
      throw e;
    }
  }

  private async readWith<T>(session: ReadSession, op: string, args: Record<string, unknown>): Promise<T> {
    const call = buildCall({
      op,
      args,
      brokerId: this.pairing.brokerId,
      deviceId: this.pairing.deviceId,
      session: session.id,
      transportKey: session.transportKey,
      replyKey: publicKeyOf(session.secret),
      nowS: now(),
      random,
    });
    return this.exchange<T>(call.id, signCall(session.secret, call), openWith(session.secret));
  }

  private async session(interactive: boolean): Promise<ReadSession> {
    const id = this.pairing.brokerId;
    const existing = sessions.get(id);
    if (existing && existing.expiresAt - 30 > now()) return existing;
    const inFlight = opening.get(id);
    if (inFlight) return inFlight;
    const why = held.get(id);
    if (why && !interactive) throw why;
    const attempt = this.openSession().then(
      (session) => {
        held.delete(id);
        sessions.set(id, session);
        return session;
      },
      (e: unknown) => {
        held.set(id, isCancelled(e) || !(e instanceof Error) ? new NeedsUnlock() : e);
        throw e;
      },
    );
    opening.set(id, attempt);
    try {
      return await attempt;
    } finally {
      opening.delete(id);
    }
  }

  /** `tries` above 1: ask again while the computer says it does not know this phone, which it needs a moment for after pairing. */
  private async openSession(tries = 1): Promise<ReadSession> {
    const secret = newSecretKey(random);
    const replySecret = newSecretKey(random);
    try {
      // A call can be used once, so each try is its own, all signed in the one Face ID.
      const calls = Array.from({ length: tries }, () =>
        buildCall({
          op: "session.open",
          args: { read_key: publicKeyOf(secret), ttl_s: SESSION_S },
          brokerId: this.pairing.brokerId,
          deviceId: this.pairing.deviceId,
          replyKey: publicKeyOf(replySecret),
          nowS: now(),
          random,
        }),
      );
      const prompt = tries > 1 ? "Finish pairing with this computer" : `View ${this.label()}`;
      const signed = await (await deviceKey()).unlock(prompt, (k) => calls.map((call) => ({ call, sig: k.sign(call) })));
      let data: Opened | undefined;
      for (const [i, one] of signed.entries()) {
        try {
          data = await this.exchange<Opened>(one.call.id, one, openWith(replySecret), false, tries > 1 ? 8 : 20);
          break;
        } catch (e) {
          if (!(e instanceof AdminRefused && e.code === "unknown_device") || i === signed.length - 1) throw e;
          await new Promise((r) => setTimeout(r, 1500));
        }
      }
      if (!data) throw new AdminUnavailable(`${this.label()} did not answer.`);
      transportKeys.set(this.pairing.brokerId, data.transport_key);
      if (typeof data.you_are_owner === "boolean") owners.set(this.pairing.brokerId, data.you_are_owner);
      if (data.computer && data.computer !== this.pairing.computerName) {
        // Remembered so lists and Face ID prompts can call the computer by name.
        this.pairing.computerName = data.computer;
        void updatePairing(this.pairing.brokerId, { computerName: data.computer }).catch(() => undefined);
      }
      return { id: data.session, secret, expiresAt: data.expires_at, transportKey: data.transport_key };
    } catch (e) {
      secret.fill(0);
      throw e;
    } finally {
      replySecret.fill(0);
    }
  }

  private label(): string {
    return computerLabel(this.pairing);
  }

  private async exchange<T>(
    callId: string,
    envelope: unknown,
    open: Parameters<typeof openResult>[2],
    change = false,
    waitS = 20,
  ): Promise<T> {
    // The computer answers within a second or two when it is running. A change
    // gets longer: giving up on one that is still being made invites doing it twice.
    const rounds = change ? 3 : 2;
    let lost = 0;
    let raw: unknown | null = null;
    try {
      raw = await this.relay.postAdmin(envelope, waitS);
    } catch (e) {
      // A connection lost while waiting: the relay may hold the call, or its answer by now.
      if (!(e instanceof RelayUnreachable && e.mayHaveArrived)) throw this.transportProblem(e);
      lost = 1;
    }
    for (let i = 0; i < rounds; i++) {
      if (raw === null) {
        try {
          raw = await this.relay.adminResult(callId, waitS);
        } catch (e) {
          if (e instanceof RelayUnreachable && lost < 3) {
            lost += 1;
            await new Promise((r) => setTimeout(r, 1000));
            i -= 1;
            continue;
          }
          if (change) throw new AdminUnanswered(`Lost the connection to ${this.label()} before it answered. The change may have been made: pull down to check before trying again.`);
          // 404 here: the relay restarted and forgot the call. An old relay without the channel already said so above.
          if (e instanceof RelayRefused && e.status === 404) throw new AdminUnavailable("The relay restarted before the answer came. Pull down to try again.");
          throw this.transportProblem(e);
        }
      }
      if (raw === null) continue;
      const answer: AdminAnswer<T> = openResult<T>(
        raw as SignedAdminResult,
        { brokerId: this.pairing.brokerId, brokerPublicKey: this.pairing.brokerPublicKey, callId },
        open,
      );
      if (answer.ok) return answer.data;
      throw new AdminRefused(answer.error.code, answer.error.message);
    }
    if (change) {
      throw new AdminUnanswered(`${this.label()} did not answer in time. The change may still have been made: pull down to check before trying again.`);
    }
    throw new AdminUnavailable(`The relay is up, but ${this.label()} did not answer. Is it on, and is agent-auth running there?`);
  }

  /** A failure to get a call to the relay, in words. */
  private transportProblem(e: unknown): Error {
    if (e instanceof RelayUnreachable) {
      return new AdminUnavailable(`Can't reach the relay for ${this.label()} (${e.host}). Check this phone's connection, and that Tailscale is on if you use it.`);
    }
    if (e instanceof RelayRefused) {
      if (e.status === 404) return new AdminUnavailable("This computer's relay is too old for the control centre. Update agent-auth there.");
      if (e.status === 401 || e.status === 403) return new AdminUnavailable("This computer no longer accepts this phone. Pair again.");
      if (e.status === 429) return new AdminUnavailable("Too many requests are waiting for this computer. Try again in a moment.");
      return new AdminUnavailable("The relay would not take the request. Try again in a moment.");
    }
    return e instanceof Error ? e : new Error("Could not reach the computer.");
  }
}
