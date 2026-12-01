# Security policy

agent-auth stores and uses other people's credentials. Security reports are
the most useful contribution you can make, and they are taken seriously.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. That creates a private advisory visible
only to you and the maintainers.

Please include:

- What an attacker can do, and what they need first (which
  [isolation level](docs/THREAT_MODEL.md#isolation-levels), network position
  or access).
- Steps or a proof of concept, and the commit you tested.
- Whether you believe it is already public.

What to expect: an acknowledgement within 7 days, an assessment and a plan
within 30 days, and credit in the advisory if you want it. Please give us a
reasonable time to release a fix before you publish.

## What counts

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) first. It lists what
agent-auth does not protect against, such as an agent with a shell as your OS
user taking already-signed-in sessions. Those are known limits, not
vulnerabilities, unless you find a way to do more than the document admits.

In scope, for example:

- Any way for the agent (through MCP tools only) to obtain a stored secret,
  a released vault key or a one-time code.
- A secret typed or presented on an origin other than the one it was stored
  for.
- An approval accepted without a valid signature from a paired approver, or
  applied to a request other than the one signed.
- Opening a vault item without the approver's key.
- The relay, a network attacker or an unlinked tailnet node forging,
  altering or replaying an approval, a pairing, a key transfer or a sync
  message.
- Reaching the local daemon from a web page or from another OS user.
- A statement in the docs that is false in a way that makes users less safe.

Out of scope:

- Anything that requires a compromised phone OS, or root on the computer.
- The documented level-1 limits, as long as they behave as documented.
- Denial of service by the relay operator (dropping messages).
- Findings in upstream dependencies without a path to exploit them here.
  Report those upstream.

## Supported versions

agent-auth is pre-release. Only the latest commit on the default branch
receives fixes. There are no releases yet, so pin a commit and watch the
repository's security advisories.
