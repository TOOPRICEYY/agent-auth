/** Shapes of admin op results (protocol/ADMIN.md). Labels and metadata only. */

export interface Lockout {
  locked: boolean;
  until: number;
  by: string;
}

export interface Status {
  broker_id: string;
  computer: string;
  version: string;
  isolation: string;
  lockout: Lockout;
  relay: { configured: boolean; url: string };
  devices: number;
  accounts: number;
  standing_grants: number;
  audit: { intact: boolean; entries: number };
  ops: string[];
  /** Whether this phone is the first approver, the one that may loosen rules. Absent from an older computer. */
  you_are_owner?: boolean;
}

/**
 * `prompts.get`: how long an agent must wait after a request nobody answered,
 * and how long a request itself waits for an answer. The second is absent from
 * a computer that cannot change it.
 */
export interface PromptRules {
  unanswered_wait_s: number;
  default_s: number;
  min_s: number;
  max_s: number;
  answer_within_s?: number;
  answer_default_s?: number;
  answer_min_s?: number;
  answer_max_s?: number;
}

/** `links.list`: an address where the login stored for another one may be used too. */
export interface LinkRow {
  login: string;
  address: string;
  scope: "code" | "all";
  at: number;
}

export interface DeviceRow {
  device_id: string;
  name: string;
  kind: "phone" | "mac";
  paired_at: number;
  same_computer: boolean;
  holds_vault_keys: boolean;
  is_you: boolean;
  /** Paired but not yet confirmed by an approver that counts. Approves nothing until then. */
  pending: boolean;
  /** The first approver paired: the only one that may loosen rules. */
  is_owner?: boolean;
}

export interface GrantRow {
  origin: string;
  account: string;
  methods: string[];
  device_id: string;
  seconds_left: number;
}

export interface AgentSession {
  name: string;
  url: string;
  last_used: string;
  open: boolean;
  signing_in: boolean;
}

export interface AuditEntry {
  index: number;
  hash: string;
  ts: number;
  event: string;
  [field: string]: unknown;
}

/** vault.list (Mac thread). */
export interface AccountRow {
  origin: string;
  label: string;
  methods: string[];
  approvers: string[];
  blocked?: boolean;
  /** The login used on this site when none is named. Absent from an older computer. */
  default?: boolean;
}

/** vault.defaults: which login a site uses when none is named, and who last chose it. */
export interface DefaultRow {
  origin: string;
  label: string;
  by: "agent" | "app" | "computer";
  device_id: string | null;
  /** The approver's name, when one chose it. */
  device: string | null;
  at: number;
  /** The default before this change, if there was one. */
  before: string | null;
}

/** vault.list. `total` counts the matches before paging; an older computer sends everything and no total. */
export interface AccountList {
  accounts: AccountRow[];
  total?: number;
}

/** A site's rules as they apply (policy.get `effective`). */
export interface SitePolicyRow {
  approval: "always" | "grant" | "never";
  max_grant_ttl_s: number;
  methods: string[];
  approvers: string[];
  same_machine: boolean;
  blocked: boolean;
  fill_in_browser?: boolean;
  agent_fill?: boolean;
  agent_session?: boolean;
}

export interface SiteView {
  origin: string;
  written: Record<string, unknown>;
  effective: SitePolicyRow;
  /** True when the site has its own rules; false when it follows the defaults. */
  custom: boolean;
}

/** policy.get. Changes go through policy.set_site {origin, set, unset}. */
export interface PolicyView {
  default: { written: Record<string, unknown>; effective: SitePolicyRow };
  sites: SiteView[];
  blocked: string[];
  methods: string[];
}

/** status.health (Mac thread): a doctor view. */
export interface Health {
  relay: { configured: boolean; url: string; up?: boolean; push?: unknown; problem?: string; installed_here?: boolean };
  tailscale: { found: boolean; funnel?: boolean };
  daemon: { pid: number; browser: string | null; open_sessions: number };
  waiting_approvals: number;
}
