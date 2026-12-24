# Contributing to agent-auth

Thanks for helping. agent-auth handles other people's credentials, so the bar
for changes is higher than usual in two places: anything that touches a
secret, a key or a trust decision, and anything that changes what the docs
promise. Both are described below.

Found a vulnerability? Do not open an issue. See [SECURITY.md](SECURITY.md).

## Repository layout

| Path | What | Language |
|---|---|---|
| `src/agent_auth/` | Broker daemon, MCP server, CLI | Python 3.11+ |
| `src/agent_auth/auth/` | One module per login method behind one interface | |
| `src/agent_auth/approvals/` | Signed request/decision protocol, devices, grants, key transfer | |
| `src/agent_auth/vault/`, `policy/`, `audit/`, `sync/` | As named | |
| `services/relay/` | Relay: mailbox and push doorbell | Python |
| `apps/mobile/` | Approval app | TypeScript, Expo / React Native |
| `apps/mac/` | Mac menu-bar approver; `ApproverCore` holds the wire formats | Swift |
| `protocol/` | JSON Schemas and cross-language test vectors | generated |
| `bin/agent-auth.js` | The `npx` shim that bootstraps uv | Node |
| `tests/` | Broker tests, including real-browser tests against a fake site | Python |
| `docs/` | Guide, configuration, threat model, architecture | |

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before a non-trivial change.
It explains why things are the way they are, and most "simplifications" that
look obvious are discussed there.

## Set up

Python side (needs [uv](https://docs.astral.sh/uv/)):

```bash
uv venv && source .venv/bin/activate
uv pip install -e '.[dev,qr]' -e services/relay
python -m pytest -n 6 --dist worksteal
```

`-n 6` runs six tests at once; each has its own ports, Chrome profile, broker and
state folder. Plain `python -m pytest` runs them one after another.

A sign-in is mostly waiting, so the tests that run the real extension and the
real broker let every wait pass four times as fast
([tests/quick.py](tests/quick.py)). That is done to the test's own copies; the
product has no setting for it. In such a test, write a delay as the product's
seconds: `time.sleep(s(15))`. `AGENT_AUTH_TEST_PACE=1` runs with the real times,
as CI does every night. After changing a wait in the product, run that too.

Browser tests need a Chromium. They use `AGENT_AUTH_TEST_CHROMIUM` if set, or
Playwright's own (`python -m playwright install chromium`), and are skipped if
neither is found. CI runs the suite in parts and fails if any test did not run or
skipped itself ([tests/shards.py](tests/shards.py)), so do not rely on the skip.

Mobile app (Node 22, as in CI):

```bash
cd apps/mobile
npm install
npm run typecheck
npm test
```

Running the app on a device needs an Expo development build; see
[apps/mobile/README.md](apps/mobile/README.md). Use `npx expo install` to add
Expo packages so versions match the SDK.

Running the broker from your checkout: `agent-auth serve` in the virtualenv,
and point your MCP client at the checkout instead of GitHub:

```json
{ "mcpServers": { "agent-auth": { "command": "/path/to/checkout/.venv/bin/agent-auth" } } }
```

Use a throwaway state directory while developing so you do not touch your
real vault: `export AGENT_AUTH_HOME=$(mktemp -d)`.

## Making a change

1. Open an issue first for anything beyond a small fix, so the approach can be
   agreed before you write it.
2. Keep pull requests to one concern. A refactor and a behaviour change are two
   pull requests.
3. Add or update tests. Login methods are tested against `tests/fakesite.py`
   in a real browser; protocol and crypto changes need tests on both the
   Python and TypeScript sides.
4. Update the docs in the same pull request (see below).
5. CI must pass: `pytest`, and in `apps/mobile` `npm run typecheck` and
   `npm test`.

### Changing the wire protocol

The Python models in `src/agent_auth/approvals/models.py` are the source of
truth. Change them first, then:

```bash
python protocol/gen.py                      # schemas + broker-v1.json vectors
cd apps/mobile && GEN_VECTORS=1 npm test    # device-v1.json vectors
```

Update `apps/mobile/src/protocol/types.ts` and `apps/mac/Sources/ApproverCore` until all three test suites pass (`swift test` in `apps/mac` needs macOS; CI runs it on changes to `apps/mac` or `protocol`). Never
edit the vectors by hand. A change an older phone or broker would misread is a
breaking change and needs a new protocol version `v`. Details:
[protocol/README.md](protocol/README.md).

### Adding a kind of request for the phone to approve

Every kind goes through `src/agent_auth/approvals/asking.py`. Do not write its
checks or its waiting again:

1. Add the signed request and decision to `approvals/models.py` (see above).
2. In a module of its own, write `accept`. Its first step is `check_answer`,
   which decides whether an answer is from an approver that counts, for this
   very request, in time. After that, check what only your kind has.
3. Subclass `Desk` (or `ChromeDesk` in `approvals/fill.py`, for what ends up in
   the person's own Chrome) and send with `_ask`. It counts the prompt, asks
   over every channel, waits, writes the audit log and cleans up.

`tests/test_asking.py` has the smallest desk there can be.

### Security-sensitive changes

A change is security-sensitive if it touches any of: `sealed.py`,
`approvals/`, `vault/`, `policy/`, `hardening.py`, `pairing.py`, `sync/`,
`auth/` (any method that types or presents a secret), `apps/mobile/src/crypto/`,
`apps/mobile/src/approvals/`, `apps/mobile/src/transfer/`, `apps/mac/`, or the relay's
authentication.

For these:

- Say in the pull request description which part of the threat model it
  affects, and why the change keeps the guarantee in
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#the-guarantee).
- Add a test for the attack, not only for the feature: the wrong origin, the
  swapped request, the replayed decision, the key sealed to the wrong device.
  The existing tests show the pattern.
- Do not add a code path in which a secret, a released key or a one-time code
  reaches an MCP tool result, a log line, the audit log, an exception message
  or the relay in the clear.
- Do not add an MCP tool that reads or writes secrets, pairs devices, changes
  policy or approves anything. Those stay commands a person runs.
- Do not add dependencies to the crypto paths without discussion. The phone
  uses `@noble/*` and the broker uses `cryptography`, deliberately.
- Fail closed. A malformed policy, an unknown key, an unverifiable signature
  or a missing device is an error, never a fallback to something looser.

These changes need a review from a maintainer before merging, even when CI is
green.

### Docs must match behaviour

The docs are a security boundary of their own: people decide what to trust
from them. So:

- If a change alters anything a document states (a command, a default, a
  limit, a file, an environment variable, a guarantee, a gap), update that
  document in the same pull request.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and the "What is real and what
  is a stub" table in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) must stay
  honest. Do not describe something as implemented until it is tested, and
  say "tested by hand" or "not run on a device" where that is the truth.
- Write plainly. Explain a term the first time it appears.

## Style

- Python: type hints, small modules, comments that say *why*. Match the
  surrounding code. Errors that reach the agent should say what to do next.
- TypeScript: strict mode, no `any` in protocol or crypto code.
- Commit messages: an imperative summary line, then a body explaining why.

## License

By contributing you agree that your contribution is licensed under the
project's [MIT license](LICENSE).
