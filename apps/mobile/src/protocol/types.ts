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
  /** With wants_otp: seeds this phone can compute the code from. */
  codes?: SealedCode[];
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

/** An authenticator seed only this phone can open. Answered with a code, never with the key. See approvals/phoneCode.ts. */
export interface SealedCode extends WrappedKey {
  /** base64url nonce || ciphertext of the seed, as the vault stores it. */
  data: string;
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
  envelope: SignedRequest | SignedTransferRequest | SignedFillRequest | SignedSessionRequest;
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
  /** An authenticator seed that stays on phones: opened and sealed under `codeKeyInfo`, and never for a Mac. */
  code?: boolean;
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

// Browser fill: a login for the person's own Chrome. Twin of the Fill* models in
// agent_auth/approvals/models.py.

export interface FillBrowser {
  enc_public_key: string;
  nonce: string;
  code: string;
}

export interface FillRequest {
  v: 1;
  kind: "browser_fill";
  id: string;
  broker_id: string;
  created_at: number;
  expires_at: number;
  origin: string;
  account: string;
  methods: Method[];
  browser: FillBrowser;
  wants_otp: boolean;
  keys: WrappedKey[];
  /**
   * Who started it. "agent": nobody at the browser clicked; the agent asked.
   * Absent from brokers that predate this, which only ever meant "person".
   */
  asked_by?: "person" | "agent";
  /** The agent's own words. Unverified: show it as a claim. */
  reason?: string;
  /** The tab's title as Chrome reports it. Written by the web page: show it as such. */
  tab_title?: string;
  /**
   * Where the login is saved, when the page asking is on another address.
   * Vault keys are bound to this one. Always comes with `link`.
   */
  login_origin?: string;
  /** The page's form sends what is filled in to this other address. */
  sends_to?: string;
  /** "ask": the two addresses are not linked yet, and approving links them. Otherwise how far they are linked. */
  link?: "ask" | LinkScope;
  /** Other linked addresses where the code from this approval may also be used. */
  code_origins?: string[];
  /** With wants_otp: seeds this phone can compute the code from. Bound to the login's address. */
  codes?: SealedCode[];
  /** The next step of a sign-in this phone just approved. */
  follows?: boolean;
  /** The site can text a code instead. A deny with `instead: "text"` asks for that. */
  can_text?: boolean;
  /** The site's own button for that, and what it says beside it. Written by the web page: show it as such. Nothing to type yet. */
  text_offer?: { button: string; says: string };
  /** The site has been told to text the code this request asks for. */
  texted?: boolean;
  /** The page asks once more after it was given a code: that one was not taken, or it wants another. */
  again?: boolean;
  /** The page is in agent-auth's own browser: `browser` holds a key made for this request, which no camera has seen. */
  own_browser?: boolean;
  /** What the page asks at this step, for the person to answer here. See fill/ask.ts. */
  ask?: PageAsk;
  /** The agent, not agent-auth, chose which boxes on the page to use. */
  fields?: ChosenFields;
}

/** One step of a sign-in in the page's own words. Written by the web page: show it as such. */
export interface PageAsk {
  /** "ways", "code", "question", "wait", or one this app does not know yet. */
  kind: string;
  says?: string;
  choices?: { id: string; label: string; says?: string }[];
  inputs?: { id: string; label: string; keyboard?: "number" | "text"; secret?: boolean; max_length?: number }[];
  /** A number to match in the site's own app. */
  show?: string;
  /** The computer shortened the page's words. */
  cut?: boolean;
}

export interface ChosenFields {
  by: "agent";
  /** agent-auth would have picked other boxes. */
  differs?: boolean;
  /** `what`: "username", "password", "code" or "button". `label`: the page's own name for it. */
  parts: { what: string; label: string }[];
}

/** What a linked address may get from a login: only its codes, or the password too. */
export type LinkScope = "code" | "all";

export interface SignedFillRequest {
  request: FillRequest;
  sig: string;
}

export interface FillDecision {
  v: 1;
  kind: "browser_fill";
  request_id: string;
  request_hash: string;
  verdict: Verdict;
  device_id: string;
  decided_at: number;
  keys: ReleasedKey[];
  otp: SealedText | null;
  browser_mac: string;
  /**
   * Sent only in answer to a request the agent started: this phone's signed
   * word that its screen said so. The broker refuses an approval without it.
   */
  asked_by?: "agent";
  /** With a deny of an agent's request: the agent may not ask on this site again. */
  never_for_agent?: boolean;
  /** With a deny. "text", of a request that has `can_text`: have the site text a code. "pick": press `picked` on the page. */
  instead?: "text" | "pick";
  /** With `instead: "pick"`: the id of the way the person chose. */
  picked?: string;
  /** With an approval: what was typed into the boxes in `ask`, each sealed to the extension as `otp` is. */
  answers?: { id: string; box: SealedText }[];
  /** 2: this phone's signed word that its screen showed `ask` and `fields`. */
  screen?: 2;
  /** With an approval: this phone's signed word that its screen named the address the login is saved for. */
  login_origin?: string;
  /** With an approval: the address the screen said the page sends it to. */
  sends_to?: string;
  /** With an approval of a "ask" link: how far to link the two addresses. */
  link?: LinkScope;
}

export interface SignedFillDecision {
  decision: FillDecision;
  sig: string;
}

// Session hand-over: sign the person's own Chrome in without the password going
// there. Twin of the Session* models in agent_auth/approvals/models.py.

export interface SessionRequest {
  v: 1;
  kind: "browser_session";
  id: string;
  broker_id: string;
  created_at: number;
  expires_at: number;
  origin: string;
  account: string;
  /** What the broker will use to sign in inside its own browser. */
  methods: Method[];
  browser: FillBrowser;
  /** One-time key of the broker's. Released item keys are sealed to it. */
  reply_key: string;
  /** One-time key the broker seals the session from. Signed here so the extension can check it. */
  sender_key: string;
  keys: WrappedKey[];
  asked_by: "person" | "agent";
  /** "page": a button on agent-auth's own page in that Chrome was pressed, by an agent or by a person there. Absent from an older computer. */
  asked_on?: "" | "page";
  /** The agent's own words. Unverified: show it as a claim. */
  reason: string;
  /** The tab's title as Chrome reports it. Written by the web page. */
  tab_title: string;
}

export interface SignedSessionRequest {
  request: SessionRequest;
  sig: string;
}

export interface SessionDecision {
  v: 1;
  kind: "browser_session";
  request_id: string;
  request_hash: string;
  verdict: Verdict;
  device_id: string;
  decided_at: number;
  keys: ReleasedKey[];
  browser_mac: string;
  never_for_agent: boolean;
}

export interface SignedSessionDecision {
  decision: SessionDecision;
  sig: string;
}
