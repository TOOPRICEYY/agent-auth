/**
 * Wire types for approval protocol v1.
 *
 * Twin of src/agent_auth/approvals/models.py; the JSON Schemas in
 * protocol/schemas/ are the reference both follow. Field names and optionality
 * matter beyond typing: these objects are signed, and a field that is absent on
 * one side and null on the other produces different bytes.
 */

export type Method = "password" | "totp" | "otp" | "passkey" | "push_2fa" | "human" | "session";
export type Verdict = "approve" | "deny";
export type GrantScope = "once" | "timed";

export interface ApprovalRequest {
  v: 1;
  id: string;
  broker_id: string;
  created_at: number;
  expires_at: number;
  origin: string;
  account: string;
  methods: Method[];
  agent: { client: string; session: string };
  /** Free text written by the agent. Untrusted: show it, never act on it. */
  reason: string;
  /** Longest timed grant policy allows, in seconds. 0 means once only. */
  max_ttl_s: number;
  wants_otp: boolean;
  /** One-time public key for this request. Released keys and the OTP are sealed to it. */
  reply_key: string;
  /** Vault keys this login needs, each sealed to a paired phone. */
  keys: WrappedKey[];
}

/** A vault item's key, sealed to one phone's encryption key. */
export interface WrappedKey {
  item: string;
  device_id: string;
  epk: string;
  ct: string;
}

/** The same key on its way back, re-sealed to the request's reply key. */
export interface ReleasedKey {
  item: string;
  epk: string;
  ct: string;
}

export interface SealedText {
  epk: string;
  ct: string;
}

export interface SignedRequest {
  request: ApprovalRequest;
  sig: string;
}

export interface Decision {
  v: 1;
  request_id: string;
  request_hash: string;
  verdict: Verdict;
  scope: GrantScope;
  ttl_s: number;
  device_id: string;
  decided_at: number;
  keys: ReleasedKey[];
  /** Always present, null when unused, to match the broker's serialisation. */
  otp: SealedText | null;
}

export interface SignedDecision {
  decision: Decision;
  sig: string;
}

/** What the relay hands the phone for each pending request. */
export interface PendingEnvelope {
  id: string;
  expires_at: number;
  envelope: SignedRequest;
}
