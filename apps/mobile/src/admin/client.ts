import * as Crypto from "expo-crypto";

import { publicKeyOf } from "@/crypto/p256";
import { RelayClient, RelayStatusError } from "@/relay/client";
import { loadIdentity } from "@/storage/identity";
import type { Pairing } from "@/storage/pairingStore";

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

const SESSION_S = 600;
const random = (n: number) => Crypto.getRandomBytes(n);

interface ReadSession {
  id: string;
  secret: Uint8Array;
  expiresAt: number;
  transportKey: string;
}

// Kept in memory only, per computer. Gone when the app is closed.
const sessions = new Map<string, ReadSession>();

export class AdminUnavailable extends Error {}
export class AdminRefused extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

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
    sessions.get(brokerId)?.secret.fill(0);
    sessions.delete(brokerId);
  }

  async read<T = Record<string, unknown>>(op: string, args: Record<string, unknown> = {}): Promise<T> {
    let session = await this.session();
    try {
      return await this.readWith<T>(session, op, args);
    } catch (e) {
      // The computer restarted (sessions live in its memory) or the session ran out: open a new one once.
      if (e instanceof AdminRefused && e.code === "session_expired") {
        AdminClient.forget(this.pairing.brokerId);
        session = await this.session();
        return this.readWith<T>(session, op, args);
      }
      throw e;
    }
  }

  /**
   * A change. `prompt` is what Face ID shows, e.g. "Unpair Gabriel's Mac".
   * `secrets` (vault.put) are sealed for this call only; the caller should zero them after.
   */
  async write<T = Record<string, unknown>>(
    prompt: string,
    op: string,
    args: Record<string, unknown> = {},
    secrets?: Record<string, Uint8Array>,
  ): Promise<T> {
    const session = await this.session();
    const replySecret = newSecretKey(random);
    try {
      const call = buildCall({
        op,
        args,
        brokerId: this.pairing.brokerId,
        deviceId: this.pairing.deviceId,
        transportKey: session.transportKey,
        replyKey: publicKeyOf(replySecret),
        nowS: now(),
        random,
        secrets,
      });
      const signed = await (await deviceKey()).unlock(prompt, (k) => ({ call, sig: k.sign(call) }));
      return await this.exchange<T>(signed.call.id, signed, openWith(replySecret));
    } finally {
      replySecret.fill(0);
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

  private async session(): Promise<ReadSession> {
    const existing = sessions.get(this.pairing.brokerId);
    if (existing && existing.expiresAt - 30 > now()) return existing;
    const secret = newSecretKey(random);
    const replySecret = newSecretKey(random);
    try {
      const call = buildCall({
        op: "session.open",
        args: { read_key: publicKeyOf(secret), ttl_s: SESSION_S },
        brokerId: this.pairing.brokerId,
        deviceId: this.pairing.deviceId,
        replyKey: publicKeyOf(replySecret),
        nowS: now(),
        random,
      });
      const signed = await (await deviceKey()).unlock(`View ${this.label()}`, (k) => ({ call, sig: k.sign(call) }));
      const data = await this.exchange<{ session: string; expires_at: number; transport_key: string }>(
        call.id,
        signed,
        openWith(replySecret),
      );
      const session = { id: data.session, secret, expiresAt: data.expires_at, transportKey: data.transport_key };
      sessions.set(this.pairing.brokerId, session);
      return session;
    } catch (e) {
      secret.fill(0);
      throw e;
    } finally {
      replySecret.fill(0);
    }
  }

  private label(): string {
    return this.pairing.computerName || this.pairing.brokerId;
  }

  private async exchange<T>(
    callId: string,
    envelope: unknown,
    open: Parameters<typeof openResult>[2],
  ): Promise<T> {
    try {
      await this.relay.postAdmin(envelope);
    } catch (e) {
      if (e instanceof RelayStatusError && e.status === 404) {
        throw new AdminUnavailable("This computer's relay is too old for the control centre. Update agent-auth there.");
      }
      throw e;
    }
    // The broker answers within a second or two when it is running. Two long polls, then give up.
    for (let i = 0; i < 2; i++) {
      const raw = await this.relay.adminResult(callId, 20);
      if (raw === null) continue;
      const answer: AdminAnswer<T> = openResult<T>(
        raw as SignedAdminResult,
        { brokerId: this.pairing.brokerId, brokerPublicKey: this.pairing.brokerPublicKey, callId },
        open,
      );
      if (answer.ok) return answer.data;
      throw new AdminRefused(answer.error.code, answer.error.message);
    }
    throw new AdminUnavailable("The computer did not answer. Is agent-auth running there?");
  }
}
