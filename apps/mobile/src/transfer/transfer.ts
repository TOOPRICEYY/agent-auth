import { verifyObject } from "../crypto/p256";
import { codeKeyInfo, seal, vaultKeyInfo } from "../crypto/sealed";
import type { Releaser } from "../approvals/decide";
import { b64uDecode, b64uEncode, utf8 } from "../protocol/base64url";
import { canonicalBytes, sha256B64u } from "../protocol/canonical";
import type {
  Endorsement,
  ReleasedKey,
  SignedTransferRequest,
  TransferDecision,
  TransferRequest,
  Verdict,
} from "../protocol/types";

/**
 * Key transfer, phone side. Twin of agent_auth/approvals/transfer.py, which
 * explains the design. The rule this file enforces: vault keys are re-sealed
 * only to a key this phone's camera read off the new phone's screen. What the
 * computer says the new phone's key is counts for nothing on its own.
 */

/** What a device shows as a QR code so a phone can learn its keys directly. */
export interface DeviceCard {
  device_id: string;
  name: string;
  public_key: string;
  enc_public_key: string;
  /** What sort of approver it is, and for a Mac which computer it runs on. Both end up signed. */
  kind: "phone" | "mac";
  machine_id: string;
}

const PREFIX = "agentauth://device#";
const FIELDS = ["device_id", "name", "public_key", "enc_public_key"] as const;

export function deviceCardUri(card: DeviceCard): string {
  const body = {
    v: 1,
    device_id: card.device_id,
    name: card.name,
    public_key: card.public_key,
    enc_public_key: card.enc_public_key,
    kind: card.kind,
    machine_id: card.machine_id,
  };
  return PREFIX + b64uEncode(utf8(JSON.stringify(body)));
}

export function parseDeviceCard(uri: string): DeviceCard {
  if (!uri.startsWith(PREFIX)) throw new Error("That is not another phone's agent-auth code.");
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(b64uDecode(uri.slice(PREFIX.length)))) as Record<string, unknown>;
  } catch {
    throw new Error("The code could not be read. Try again.");
  }
  if (body.v !== 1) throw new Error("That code is from a newer version. Update the app.");
  for (const field of FIELDS) {
    if (typeof body[field] !== "string" || !body[field]) throw new Error("The code is incomplete.");
  }
  // Codes from before these two fields existed were all phones.
  const kind = body.kind ?? "phone";
  const machine = body.machine_id ?? "";
  if ((kind !== "phone" && kind !== "mac") || typeof machine !== "string") throw new Error("The code is incomplete.");
  return { ...(Object.fromEntries(FIELDS.map((f) => [f, body[f]])) as Record<(typeof FIELDS)[number], string>), kind, machine_id: machine };
}

export type TransferProblem = "bad_signature" | "wrong_broker" | "expired" | "bad_version" | "not_for_me";

/** Same checks as a sign-in request, plus: is this phone the one being asked? */
export function checkTransfer(
  signed: SignedTransferRequest,
  broker: { id: string; publicKey: string },
  deviceId: string,
  nowS: number,
): TransferProblem | null {
  const request = signed.request;
  if (request.v !== 1 || request.kind !== "key_transfer") return "bad_version";
  if (!verifyObject(broker.publicKey, request, signed.sig)) return "bad_signature";
  if (request.broker_id !== broker.id) return "wrong_broker";
  if (nowS >= request.expires_at) return "expired";
  // Phones paired with one computer share its mailbox, so the new phone sees
  // this request too. It is not addressed to it and cannot act on it.
  if (request.device_id !== deviceId) return "not_for_me";
  return null;
}

/** For the screen: how much is being handed over. */
export function transferSummary(request: TransferRequest): { logins: number; sites: string[] } {
  // One login is several items (password, authenticator seed); people count logins.
  return { logins: new Set(request.items.map((i) => `${i.origin}\n${i.account}`)).size, sites: [...new Set(request.items.map((i) => i.origin))].sort() };
}

export class TransferMismatch extends Error {
  constructor() {
    super("The phone you scanned is not the one your computer asked about. Nothing was shared. Do not continue.");
  }
}

/** True only if the scanned phone is exactly the device and key named in the request. */
export function cardMatches(request: TransferRequest, card: DeviceCard): boolean {
  return card.device_id === request.new_device.device_id && card.enc_public_key === request.new_device.enc_public_key;
}

/**
 * What this phone signs to make the scanned device an approver. Built only
 * from the scan: a computer that lied about the device's keys, its kind or
 * which machine it runs on gets a signature that does not fit its records.
 */
export function buildEndorsement(scanned: DeviceCard, endorserId: string, nowS: number): Endorsement {
  return {
    v: 1,
    kind: "approver_endorsement",
    device_id: scanned.device_id,
    name: scanned.name,
    public_key: scanned.public_key,
    enc_public_key: scanned.enc_public_key,
    device_kind: scanned.kind,
    machine_id: scanned.machine_id,
    endorser_id: endorserId,
    endorsed_at: nowS,
  };
}

export function buildTransferDecision(
  request: TransferRequest,
  deviceId: string,
  verdict: Verdict,
  nowS: number,
  /** The new phone, as scanned. Required to approve. */
  scanned?: DeviceCard,
  releaser?: Releaser,
): { decision: TransferDecision; skipped: number; endorsement?: Endorsement } {
  const keys: ReleasedKey[] = [];
  let skipped = 0;
  let endorsement: Endorsement | undefined;
  if (verdict === "approve") {
    if (!scanned || !releaser) throw new Error("Scan the new phone's code first.");
    if (!cardMatches(request, scanned)) throw new TransferMismatch();
    endorsement = buildEndorsement(scanned, deviceId, nowS);
    for (const item of request.items) {
      // Same context going out as coming in: on the new phone this is an
      // ordinary vault key, bound to the same site, account and item.
      if (item.code && scanned.kind !== "phone") {
        skipped += 1; // a seed kept on phones stays on phones, whatever the computer asks for
        continue;
      }
      const info = (item.code ? codeKeyInfo : vaultKeyInfo)(item.origin, item.account, item.item);
      let key: Uint8Array;
      try {
        key = releaser.open({ epk: item.epk, ct: item.ct }, info);
      } catch {
        skipped += 1; // mislabelled or damaged; leave it out, share the rest
        continue;
      }
      // Sealed to the key the camera saw, not to the one in the request.
      // They are equal (checked above); using the scan makes that structural.
      keys.push({ item: item.item, ...seal(scanned.enc_public_key, key, info, releaser.random) });
      key.fill(0);
    }
  }
  const decision: TransferDecision = {
    v: 1,
    kind: "key_transfer",
    request_id: request.id,
    request_hash: sha256B64u(canonicalBytes(request)),
    verdict,
    device_id: deviceId,
    decided_at: nowS,
    keys,
  };
  return { decision, skipped, endorsement };
}
