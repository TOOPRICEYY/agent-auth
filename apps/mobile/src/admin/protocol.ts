import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import { type Random, type SealedBox, adminCallInfo, adminResultInfo, adminSecretInfo, openBox, seal } from "../crypto/sealed";
import { b64uEncode } from "../protocol/base64url";
import { canonicalBytes } from "../protocol/canonical";

/**
 * The admin API's wire format (protocol/ADMIN.md). Pure functions only, so the
 * same code is what the tests and the shared vectors exercise.
 */

export interface AdminCall {
  v: 1;
  kind: "admin_call";
  id: string;
  broker_id: string;
  device_id: string;
  session?: string;
  issued_at: number;
  expires_at: number;
  reply_key: string;
  payload?: SealedBox;
  op?: string;
  args?: Record<string, unknown>;
}

export interface SignedAdminCall {
  call: AdminCall;
  sig: string;
}

export interface AdminResult {
  v: 1;
  kind: "admin_result";
  call_id: string;
  broker_id: string;
  issued_at: number;
  box: SealedBox;
}

export interface SignedAdminResult {
  result: AdminResult;
  sig: string;
}

export type AdminAnswer<T = Record<string, unknown>> =
  | { ok: true; data: T }
  | { ok: false; error: { code: string; message: string } };

/** Ops sent in the clear. Everything else is sealed to the broker's transport key. */
export const CLEAR_OPS = new Set(["session.open"]);
export const CALL_LIFETIME_S = 60;

export function newSecretKey(random: Random): Uint8Array {
  // Same rejection loop as the device key: retry until the bytes are a valid scalar.
  for (;;) {
    const sk = random(32);
    try {
      publicKeyOf(sk);
      return sk;
    } catch {
      /* out of range, try again */
    }
  }
}

export interface CallInput {
  op: string;
  args?: Record<string, unknown>;
  brokerId: string;
  deviceId: string;
  /** Read session id; the call is then signed by that session's read key. */
  session?: string;
  /** Needed for every op except session.open. */
  transportKey?: string;
  replyKey: string;
  nowS: number;
  /** Seconds the call stays good for. The computer refuses one signed more than two minutes ago. */
  lifetimeS?: number;
  random: Random;
  /**
   * Secrets to carry in, by argument name (vault.put's `login`, `totp`). Each is
   * sealed on its own to the transport key, bound to this call id and name, and
   * placed in args; so it is sealed twice, and the broker opens it only for this call.
   */
  secrets?: Record<string, Uint8Array>;
}

/** Build the unsigned call. Sign `call` with signObject(...) and wrap it as {call, sig}. */
export function buildCall(input: CallInput): AdminCall {
  const id = b64uEncode(input.random(18));
  const call: AdminCall = {
    v: 1,
    kind: "admin_call",
    id,
    broker_id: input.brokerId,
    device_id: input.deviceId,
    issued_at: input.nowS,
    expires_at: input.nowS + (input.lifetimeS ?? CALL_LIFETIME_S),
    reply_key: input.replyKey,
  };
  if (input.session) call.session = input.session;
  if (CLEAR_OPS.has(input.op)) {
    if (input.secrets && Object.keys(input.secrets).length) throw new Error(`${input.op} cannot carry secrets`);
    call.op = input.op;
    call.args = input.args ?? {};
  } else {
    const transportKey = input.transportKey;
    if (!transportKey) throw new Error("no transport key yet; open a session first");
    const args: Record<string, unknown> = { ...(input.args ?? {}) };
    for (const [field, plain] of Object.entries(input.secrets ?? {})) {
      args[field] = seal(transportKey, plain, adminSecretInfo(id, field), input.random);
    }
    call.payload = seal(
      transportKey,
      canonicalBytes({ op: input.op, args }),
      adminCallInfo(id),
      input.random,
    );
  }
  return call;
}

export const signCall = (secretKey: Uint8Array, call: AdminCall): SignedAdminCall => ({
  call,
  sig: signObject(secretKey, call),
});

export class AdminResultError extends Error {}

/**
 * Check the broker signed the result for this very call, then open it.
 * The relay is not trusted: an unsigned or mismatched result is an error,
 * never shown.
 */
export function openResult<T>(
  signed: SignedAdminResult,
  expect: { brokerId: string; brokerPublicKey: string; callId: string },
  open: (box: SealedBox, info: Uint8Array) => Uint8Array,
): AdminAnswer<T> {
  const r = signed?.result;
  if (!r || r.v !== 1 || r.kind !== "admin_result") throw new AdminResultError("not an admin result");
  if (!verifyObject(expect.brokerPublicKey, r, signed.sig)) throw new AdminResultError("result is not signed by this computer");
  if (r.broker_id !== expect.brokerId || r.call_id !== expect.callId) throw new AdminResultError("result answers another call");
  const plain = open(r.box, adminResultInfo(r.call_id));
  return JSON.parse(new TextDecoder().decode(plain)) as AdminAnswer<T>;
}

export const openWith = (secretKey: Uint8Array) => (box: SealedBox, info: Uint8Array) => openBox(secretKey, box, info);
