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
  /** Enclave mode only: a passkey ceremony this approver performs itself. Absent otherwise, never null. */
  webauthn?: WebAuthnRequest;
}

/** A passkey ceremony for the approver holding the key. See passkeys/ceremony.ts for the checks. */
export interface WebAuthnRequest {
  op: "create" | "get";
  /** The approver that holds (get) or will create (create) the key. */
  device_id: string;
  rp_id: string;
  /** base64url of the exact clientDataJSON the page will receive. */
  client_data_json: string;
  /** get: which of that approver's keys may answer (base64url). */
  credential_ids: string[];
  /** create: the account name the site gave. */
  user_name: string;
}

export interface WebAuthnResult {
  credential_id: string;
  authenticator_data: string;
  /** get: DER ECDSA signature, base64url. Empty for create. */
  signature: string;
  /** create: the new key, uncompressed point, base64url. Empty for get. */
  public_key: string;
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
  /** Enclave mode only. Absent (not null) otherwise, to match the broker. */
  webauthn?: WebAuthnResult;
}

export interface SignedDecision {
  decision: Decision;
  sig: string;
}

/** What the relay hands the phone for each pending request. */
export interface PendingEnvelope {
  id: string;
  expires_at: number;
  /** Unverified, and of either kind. See approvals/classify.ts. */
  envelope: SignedRequest | SignedTransferRequest;
}

// -- key transfer: giving a second phone the vault keys --------------------------

export interface NewDevice {
  device_id: string;
  name: string;
  enc_public_key: string;
}

export interface TransferItem {
  item: string;
  origin: string;
  account: string;
  epk: string;
  ct: string;
}

export interface TransferRequest {
  v: 1;
  /** Required and signed, so a transfer can never be read as a sign-in request or the reverse. */
  kind: "key_transfer";
  id: string;
  broker_id: string;
  created_at: number;
  expires_at: number;
  /** The phone being asked: one that already holds the keys. */
  device_id: string;
  /** Who the computer says should receive them. Never trusted; checked against a scan. */
  new_device: NewDevice;
  items: TransferItem[];
}

export interface SignedTransferRequest {
  request: TransferRequest;
  sig: string;
}

export interface TransferDecision {
  v: 1;
  kind: "key_transfer";
  request_id: string;
  request_hash: string;
  verdict: Verdict;
  device_id: string;
  decided_at: number;
  keys: ReleasedKey[];
}

/**
 * This phone's statement that another device is the owner's and may approve
 * too. Twin of `endorsement()` in agent_auth/approvals/devices.py. Every field
 * about the new device comes from the scan, never from the computer.
 */
export interface Endorsement {
  v: 1;
  kind: "approver_endorsement";
  device_id: string;
  name: string;
  public_key: string;
  enc_public_key: string;
  device_kind: "phone" | "mac";
  machine_id: string;
  endorser_id: string;
  endorsed_at: number;
}

export interface SignedEndorsement {
  endorsement: Endorsement;
  sig: string;
}

export interface SignedTransferDecision {
  decision: TransferDecision;
  sig: string;
  /** Sent with an approval. Without it the computer does not count the new device as an approver. */
  endorsement?: SignedEndorsement;
}

// -- hand-off: signing in by hand on this phone (agent_auth/handoff.py) -------

export interface HandoffRequest {
  v: 1;
  kind: "handoff";
  id: string;
  broker_id: string;
  created_at: number;
  expires_at: number;
  /** Where the page starts. Every picture carries where it is now. */
  origin: string;
  session: string;
  reason: string;
  agent: { client: string; session: string };
  /** The computer's one-time public key for this hand-off. */
  stream_key: string;
}

export interface SignedHandoffRequest {
  request: HandoffRequest;
  sig: string;
}

export interface HandoffDecision {
  v: 1;
  kind: "handoff";
  request_id: string;
  request_hash: string;
  verdict: Verdict;
  device_id: string;
  decided_at: number;
  /** This phone's one-time public key. Empty on a deny. */
  stream_key: string;
}

export interface SignedHandoffDecision {
  decision: HandoffDecision;
  sig: string;
}
