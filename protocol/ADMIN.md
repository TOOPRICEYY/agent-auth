# Admin API v1

How an approver app (iPhone or Mac) sees and changes its broker: devices,
grants, audit log, lockout, and (from the Mac thread) vault and policy. One
envelope, one dispatcher (`agent_auth.admin_api.core.AdminAPI.dispatch`), any
transport: the relay mailbox (phone and Mac) or the daemon's loopback route (Mac).

## Envelope

```
SignedAdminCall  { call: AdminCall, sig }
AdminCall        { v: 1, kind: "admin_call", id, broker_id, device_id, session?,
                   issued_at, expires_at, reply_key, payload? | (op, args)? }
SignedAdminResult{ result: AdminResult, sig }
AdminResult      { v: 1, kind: "admin_result", call_id, broker_id, issued_at, box }
```

- Signing is the approval protocol's: ECDSA P-256/SHA-256, raw `r||s`,
  base64url, over the canonical JSON of the inner object. **Absent optional
  fields are left out**, never sent as null.
- `payload` is `{op, args}` as canonical JSON, sealed (sealed.py) to the
  broker's **transport key** with info
  `{"purpose":"agent-auth/admin-call/v1","call_id":id}`. The relay sees neither
  the op nor the site names in args.
- `op`/`args` in the clear are accepted only for `session.open`, whose answer
  carries the transport key (signed by the broker key the app pinned at pairing).
- `box` is `{ok: true, data}` or `{ok: false, error: {code, message}}` as
  canonical JSON, sealed to `reply_key` with info
  `{"purpose":"agent-auth/admin-result/v1","call_id":id}`. Check the broker's
  signature and that `call_id` is yours before opening it.
- Secrets carried in (vault.put, vault.import; `vault.import_sealed` carries none the broker can read) are sealed separately to the
  transport key with info `{"purpose":"agent-auth/admin-secret/v1","call_id":id,"field":name}`.
- `kind` is required and every model forbids extra fields, so an admin call
  never parses as a decision or the other way round, although one key signs both.

## Checks (in this order)

broker_id is this broker; `|issued_at - now| <= 120 s`; not expired and
`expires_at - issued_at <= 300 s`; device paired; signature by the session's
read key (when `session` is set) or the device key; call id unused (kept until
it would have expired, across restarts); op known; clear op only for
session.open; a session may run only `read` ops; the op's device-kind rule;
the owner rule.

## The owner

One approver is the owner: the first one paired with the computer, or, if that
one has been removed, the standing approver paired longest ago. `status.get`
answers `you_are_owner`, and `devices.list` marks the owner with `is_owner`.

Any approver may tighten: `security.lockout`, `policy.block_add`,
`grants.revoke`, `grants.revoke_all`, `sessions.revoke`, `vault.remove`,
unpairing itself, and a `policy.set_site` / `policy.set_default` whose `set`
holds only `blocked: true`, `fill_in_browser: false`, `agent_fill: false`,
`agent_session: false`, `manual_fill: false`, `same_machine: false` or
`approval: "always"`, or a `methods` list that only takes methods away from
the ones allowed now, with nothing in `unset`; and a `prompts.set` that makes
the wait longer.

Only the owner may widen: `security.unlock`, `policy.block_remove`,
`policy.remove_site`, every other policy change, a `prompts.set` that
makes the wait shorter, `devices.pair_start`,
`devices.grant_keys`, and unpairing another approver. From anyone else these
answer `{ok: false, error: {code: "owner_only"}}`. A second phone, or a Mac
paired later, is an approver; it is not a second administrator.

## Scopes

- **write**: signed with the device key on that very call. The apps only sign
  after Face ID / Touch ID. Audited as `admin.<op>` with the device id.
- **read**: may be signed by a read session's key. `session.open {read_key, ttl_s}`
  (device key, at most 15 minutes, 4 per device) delegates an ephemeral P-256
  key that the app keeps in memory; reads are signed by it and use it as
  `reply_key`. Unpairing a device ends its sessions. Sessions survive a
  restart of the daemon (`admin_sessions.json`: public keys only) until they run out.

## Ops

| Op | Scope | Args | Returns |
|---|---|---|---|
| `session.open` | read (device key) | `read_key`, `ttl_s` | `session`, `expires_at`, `transport_key`, `broker_id`, `ops_version`, `computer` (its name, for display), `you_are_owner` |
| `session.close` | read | | |
| `status.get` | read | | version, isolation, lockout, relay, counts, audit intact, `ops` |
| `devices.list` | read | | `devices[]`: id, name, kind, paired_at, same_computer, holds_vault_keys, is_you |
| `devices.rename` | write | `device_id`, `name` | |
| `devices.unpair` | write | `device_id` | refuses the last device holding vault keys |
| `grants.list` | read | | standing timed approvals |
| `grants.revoke_all` | write | | count |
| `sessions.list` | read | | the agent's browser sessions (daemon) |
| `sessions.revoke` | write | `name` | closes it and deletes its sign-ins |
| `audit.page` | read | `limit`, `before`, `event_prefix`, `origin` | entries newest first, each with `index` and `hash` |
| `audit.verify` | read | | `intact`, `good_entries`, `head` |
| `security.lockout` | write | `hours` (1 to 720) | refuses every sign-in until then and ends all grants; never shortens one |
| `security.unlock` | write | | |
| `vault.defaults` | read | | `defaults[]`: `origin`, `label` (the account used there when a request names none), `by` (`agent`, `app` or `computer`), `device_id` and `device` (the approver's name, or null) when `by` is `app`, `at` (seconds), `before` (the label before that, or null) |
| `vault.set_default` | write | `origin`, `label` (null: no default) | `origin`, `changed`, `default` (a row as in `vault.defaults`, or null). Any approver may, as the agent may. Choosing the one the agent had set leaves `changed` false and `before` as it was, and sets `by`, `device_id` and `at` to this device's. `not_found` if no such account is stored there. Not synced between computers |
| `requests.accounts` | read | `request_id` | `account`, `others[]` (`label`, `default`): the accounts this waiting request could be made for instead. Empty when it cannot: a code after a password, a fill the person started. `not_found` once it no longer waits |
| `requests.switch_account` | write | `request_id`, `label` | `switched`, `account`. Approves nothing: the request is withdrawn, and a new one, with another id, comes for that account. Only by a device the site accepts as an approver |
| `vault.list` | read | `brief`, `query`, `limit` (1 to 1000), `offset` | `accounts[]` (each with `default`), `total` (before paging), `offset`. `brief` leaves out per-item detail; `query` keeps accounts whose site or name contains it |
| `policy.get` | read | `custom_only` | defaults, `sites[]`, `blocked`, `settable`. With `custom_only`, only sites that have rules of their own |
| `policy.site` | read | `origin` | `written`, `effective`, `custom`, `accounts[]` for one site, whether or not it has rules |
| `links.list` | read | | `links[]`: `login` (the address a login is stored for), `address` (where it may be used too), `scope` (`code` or `all`, the password included), `at` (seconds) |
| `links.remove` | write | `login`, `address` | `removed`. Any approver may. A link is made only by approving a fill request that asks for it |
| `prompts.get` | read | | `unanswered_wait_s` (how long a site waits after a request nobody answered), `default_s` (30), `min_s` (0), `max_s` (600); `answer_within_s` (how long a request waits for its answer), `answer_default_s` (600), `answer_min_s` (60), `answer_max_s` (1800) |
| `prompts.set` | write | `unanswered_wait_s` (whole seconds, 0 to 600), `answer_within_s` (whole seconds, 60 to 1800); one or both, and one left out stays as it is | as `prompts.get`. Any approver may lengthen the first or shorten the second; the other way is the owner's. The first applies at once, also to sites already waiting; the second from the next request (not to pairing or key transfers). The wait after a Deny and the limit on prompts are not settable |
| `chrome.status` | read | | `available`, and when set up: `native_host`, `browsers`, `extensions_allowed` |
| `vault.import_targets` | read | `origins` (1 to 500) | who an import would be encrypted to: `approvers[]` (each with its keys and the endorsement that vouches for it) and `sites`, by origin: `approvers`, `blocked`, `stored[]` (labels and kinds already there); `phone_codes: true` where items of kind `phone_totp` are understood (a seed sealed to phones only; without it the phone leaves codes out) |
| `vault.import_sealed` | write | `items` (1 to 500, by item id, as in `vault.json`), `replace`, `source` | `counts`: `password`, `totp`, `passkey`, `skipped`. The phone has already encrypted the items, so the broker never sees a secret. All or nothing per call; sending the same items again changes nothing. Errors: `no_approver`, `approvers_changed` |
| `vault.saved_codes` | read | `after` (item id, optional) | `codes[]` (at most 100): authenticator seeds of kind `totp` that the asking device has a key for, as ciphertext with that key still sealed to it; `total`, `more`. The phone seals them again as `phone_totp` and sends them with `vault.import_sealed` and `replace` |
| `updates.status` | read | | `set_up`, `possible`, `your_code` (the caller's own key as 16 letters); when set up also `you_may`, `who_may[]`, `repo`, `branch`, `phase` (`idle`, `checking`, `installing`), `waiting`, `error`, `installed`, `previous`, `offer`, `last`, `checked_at`, `extension` (`folder`, `browsers[]` with `name`, `version`, `current`, `managed` and `developer`: Chrome's Developer mode, `on`, `off` or empty for not known). See docs/UPDATES.md |
| `updates.check` | read | | `asked`. Phones only. The updater looks for a newer version; the answer comes in `updates.status`. Installs nothing |
| `updates.approve` | write | `approval`, `sig` | `handed_over`. Phones only, and only one the updater lists. `approval` is an UpdateApproval (below) with the device key's own signature. The updater checks it again and alone decides; how it went comes in `updates.status` |
| other vault.*, policy.*, devices.pair_start, devices.grant_keys | | | see `mac_ops.py` |

UpdateApproval, signed like everything else (canonical JSON, device key;
vector in `testvectors/update-v1.json`): `{v: 1, kind: "update_approval", id,
broker_id, device_id, action: "install" | "rollback", repo, from_commit,
to_commit, digest, updater_changes, issued_at, expires_at}`. All fields are
required; `digest` is the SHA-256 of the archive in hex, and empty for a
rollback; good for at most ten minutes, once.

A caller behind a relay should page: a full `vault.list` or `policy.get` for a
few hundred accounts does not fit the relay's envelope (below).

## Relay transport

| Method and path | Caller |
|---|---|
| `POST /v1/mailboxes/{id}/admin` `{envelope}` | device; with `?wait=20` it answers `200 {envelope}` with the result if that comes in time, otherwise (and on a relay from before this) `202`, then ask `/result` |
| `GET /v1/mailboxes/{id}/admin?wait=25` | broker, returns `{calls: [{id, envelope}]}`; at least once (a call unanswered 5 s after it was handed out is handed out again) |
| `POST /v1/mailboxes/{id}/admin/{cid}/result` `{envelope}` | broker |
| `GET /v1/mailboxes/{id}/admin/{cid}/result?wait=25` | device; kept for 5 minutes, so it may be asked for again |

A relay from before this channel answers 404; the app says "update the relay".

The relay refuses an envelope over 256 KB with 413. When that happens to a
result, the broker answers the call with the error `too_large` instead, so the
caller hears why rather than timing out.
