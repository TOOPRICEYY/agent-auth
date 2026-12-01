import { gcm } from "@noble/ciphers/aes.js";
import { p256 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { verifyObject } from "../crypto/p256";
import type { Random } from "../crypto/sealed";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import type { HandoffDecision, HandoffRequest, SignedHandoffRequest, Verdict } from "../protocol/types";

/**
 * Signing in by hand on this phone, for a computer whose browser has no
 * window. Twin of agent_auth/handoff.py, which explains the design.
 *
 * The rule this file keeps: pictures and input travel encrypted under keys
 * only this phone and the computer can derive, from two one-time keys whose
 * public halves are in the signed request and the signed decision. The relay,
 * and any other phone on the same mailbox, sees ciphertext.
 */

export type HandoffProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version";

export function checkHandoff(
  signed: SignedHandoffRequest,
  broker: { id: string; publicKey: string },
  nowS: number,
): HandoffProblem | null {
  const request = signed.request;
  if (request.v !== 1 || request.kind !== "handoff") return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  return null;
}

/** A one-time key pair for one hand-off. The secret never leaves this screen. */
export function streamKeyPair(random: Random): { secret: Uint8Array; publicKey: string } {
  let secret = random(32);
  while (!p256.utils.isValidSecretKey(secret)) secret = random(32);
  return { secret, publicKey: b64uEncode(p256.getPublicKey(secret, false)) };
}

export function buildHandoffDecision(
  request: HandoffRequest,
  deviceId: string,
  verdict: Verdict,
  nowS: number,
  streamPublicKey = "",
): HandoffDecision {
  return {
    v: 1,
    kind: "handoff",
    request_id: request.id,
    request_hash: sha256B64u(canonicalBytes(request)),
    verdict,
    device_id: deviceId,
    decided_at: nowS,
    stream_key: verdict === "approve" ? streamPublicKey : "",
  };
}

/** [down, up]: computer-to-phone and phone-to-computer keys. */
export function streamKeys(secret: Uint8Array, theirPublic: string, requestHash: string): [Uint8Array, Uint8Array] {
  const shared = p256.getSharedSecret(secret, b64uDecode(theirPublic), true).slice(1);
  const okm = hkdf(sha256, shared, b64uDecode(requestHash), utf8("agent-auth/handoff/v1"), 64);
  return [okm.slice(0, 32), okm.slice(32)];
}

const aad = (requestId: string, dir: "down" | "up") =>
  canonicalBytes({ purpose: "agent-auth/handoff-stream/v1", request_id: requestId, dir });

function counterBytes(n: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}

function nonceOf(counter: Uint8Array): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(counter, 4);
  return nonce;
}

export class StreamError extends Error {}

/** The phone's end of the stream: opens pictures, seals input. */
export class PhoneStream {
  private sent = 0;
  private seen = 0;
  private readonly down: Uint8Array;
  private readonly up: Uint8Array;

  constructor(
    private readonly requestId: string,
    keys: [Uint8Array, Uint8Array],
  ) {
    [this.down, this.up] = keys;
  }

  seal(message: InputEvent): { seq: number; data: string } {
    this.sent += 1;
    const counter = counterBytes(this.sent);
    const body = gcm(this.up, nonceOf(counter), aad(this.requestId, "up")).encrypt(utf8(JSON.stringify(message)));
    const raw = new Uint8Array(8 + body.length);
    raw.set(counter);
    raw.set(body, 8);
    return { seq: this.sent, data: b64uEncode(raw) };
  }

  open(data: string): Frame {
    let message: unknown;
    try {
      const raw = b64uDecode(data);
      const counter = Number(new DataView(raw.buffer, raw.byteOffset, 8).getBigUint64(0));
      if (counter <= this.seen) throw new StreamError("replayed or out of order");
      const plain = gcm(this.down, nonceOf(raw.slice(0, 8)), aad(this.requestId, "down")).decrypt(raw.slice(8));
      this.seen = counter;
      message = JSON.parse(new TextDecoder().decode(plain));
    } catch (e) {
      throw e instanceof StreamError ? e : new StreamError("did not decrypt");
    }
    const frame = message as Frame;
    if (frame?.t !== "frame" || typeof frame.url !== "string" || typeof frame.jpeg !== "string") {
      throw new StreamError("not a picture");
    }
    return frame;
  }
}

export interface Frame {
  t: "frame";
  url: string;
  w: number;
  h: number;
  jpeg: string; // standard base64
}

export const KEYS = ["Enter", "Backspace", "Tab", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"] as const;

export type InputEvent =
  | { t: "tap"; x: number; y: number }
  | { t: "text"; s: string }
  | { t: "key"; k: (typeof KEYS)[number] }
  | { t: "scroll"; dy: number }
  | { t: "back" }
  | { t: "done" };

/** The origin of a URL for the bar above the picture, or the URL itself if it has none. */
export function shownOrigin(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.origin === "null" ? url : parsed.origin;
  } catch {
    return url;
  }
}

/** How long after approving the computer has to open the stream. */
export const STREAM_OPEN_WAIT_MS = 20_000;

/**
 * Tells "the stream is not open yet" from "the stream has closed".
 *
 * The relay answers "no such stream" for both. The computer opens the stream
 * only after it has received and checked the approval, while the phone starts
 * asking for pictures the moment it has sent that approval, so the first
 * answers can be "no such stream" for a stream that is about to exist. Until
 * the stream has been seen once, that answer means "not yet", for a bounded
 * time; after it has been seen, it means the computer closed it.
 */
export class StreamOpening {
  private seen = false;

  constructor(
    private readonly startedMs: number,
    private readonly waitMs = STREAM_OPEN_WAIT_MS,
  ) {}

  read(missing: boolean, nowMs: number): "open" | "not_yet" | "closed" | "never_opened" {
    if (!missing) {
      this.seen = true;
      return "open";
    }
    if (this.seen) return "closed";
    return nowMs - this.startedMs < this.waitMs ? "not_yet" : "never_opened";
  }
}
