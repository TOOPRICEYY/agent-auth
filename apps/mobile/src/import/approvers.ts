import { verifyObject } from "../crypto/p256";

/**
 * Whose keys this phone will encrypt an import to.
 *
 * The computer sends the list of approvers. Taking it as it comes would let a
 * compromised computer slip in a key of its own and read every imported
 * password. So each approver's record comes with the signature that made it
 * an approver, and this phone follows only signatures that start from its own
 * key. The rest are left out: they can be given the keys afterwards, by
 * scanning their code (`agent-auth devices --grant`).
 */
export interface ApproverRecord {
  device_id: string;
  /** The name that was signed. `label` may be a later nickname. */
  name: string;
  label: string;
  public_key: string;
  enc_public_key: string;
  kind: "phone" | "mac";
  machine_id: string;
  endorser_id: string;
  endorsed_at: number;
  endorsement_sig: string;
}

export interface Me {
  deviceId: string;
  publicKey: string;
  encPublicKey: string;
}

export interface Trusted {
  encPublicKey: string;
  kind: "phone" | "mac";
}

/** Device id → key and kind, for this phone and every approver it vouches for, directly or through another. Both are what was signed. */
export function trustedApprovers(records: ApproverRecord[], me: Me): Map<string, Trusted> {
  // This phone's own keys come from its keychain, never from the list.
  const signing = new Map([[me.deviceId, me.publicKey]]);
  const trusted = new Map<string, Trusted>([[me.deviceId, { encPublicKey: me.encPublicKey, kind: "phone" }]]);
  for (let grew = true; grew; ) {
    grew = false;
    for (const r of records) {
      const endorser = signing.get(r.endorser_id);
      if (trusted.has(r.device_id) || !endorser || !r.endorsement_sig || !r.enc_public_key) continue;
      const signed = {
        v: 1,
        kind: "approver_endorsement",
        device_id: r.device_id,
        name: r.name,
        public_key: r.public_key,
        enc_public_key: r.enc_public_key,
        device_kind: r.kind,
        machine_id: r.machine_id,
        endorser_id: r.endorser_id,
        endorsed_at: r.endorsed_at,
      };
      if (!verifyObject(endorser, signed, r.endorsement_sig)) continue;
      signing.set(r.device_id, r.public_key);
      trusted.set(r.device_id, { encPublicKey: r.enc_public_key, kind: r.kind });
      grew = true;
    }
  }
  return trusted;
}
