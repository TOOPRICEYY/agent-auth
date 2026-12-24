# Using agent-auth from your own program

Agents that speak MCP need nothing from this page: point them at agent-auth as
in the [README](../README.md#mcp-tools). For anything else on the same computer
(a script, a scheduled job, an agent framework with tools of its own) there is
a small Python client, `agent_auth.client`. The MCP server is written on it, so
both can do exactly the same.

```python
from agent_auth.client import AgentAuthError, Client

agent_auth = Client("invoice-robot")  # the name your phone shows for a login in agent-auth's own browser

try:
    outcome = agent_auth.login("invoices", "https://billing.example/login", reason="Download the November invoices.")
except AgentAuthError as e:
    raise SystemExit(f"agent-auth: {e}")

if outcome.status == "signed_in":
    print(agent_auth.browse("invoices")["text"])
else:
    print(outcome)  # for example "denied: ..."
```

`AsyncClient` has the same methods, each to be awaited. Either starts the
daemon if it is not running. Install agent-auth into your program's environment
for the import to work.

## What it can and cannot do

It holds the agent's token and nothing more. It can ask for a sign-in, hear how
it ended, and read pages in a session that is signed in. It cannot read a
password, a code or a passkey, approve a request, add a login or change what is
allowed. There is no call for those, and the daemon refuses that token where
they are done.

| Method | What for | Returns |
|---|---|---|
| `login(name, url, account=, reason=)` | Sign a session of agent-auth's own browser in | `Outcome` |
| `sign_in(name, url, reason=)`, `complete_sign_in(name)` | Have the person sign in by hand | what to tell them |
| `browse(name, url=)` | Read a page in a session | dict: `url`, `text`, `login_required` |
| `sessions()`, `revoke(name)` | List sessions, delete one | list of dicts, text |
| `sign_in_my_browser(url, account=, reason=, browser=)` | Sign a tab of the person's own Chrome in, without a password on the page | `Outcome` |
| `fill_in_my_browser(url, fill=, account=, reason=, browser=, fields=)` | Fill a login, code or step into such a tab | `Outcome` |
| `accounts(url=)` | List stored logins: labels only | list of dicts |
| `set_default_account(url, account)` | Change which login a site uses, when the person asks for it | `Outcome` |

The two on the person's Chrome need [the extension](CHROME_EXTENSION.md).
The descriptions of the MCP tools of the same names say when to use which, and
how `fill` and `fields` work (`src/agent_auth/mcp_server.py`).

## Waiting for the phone

A call that needs a yes returns when the person has answered, which they may
take ten minutes over. Give it that time. An `AsyncClient` call that is
cancelled takes its request off the phone. One made with `Client` cannot be
cancelled; ending the program does the same.

## How it ended

`Outcome.status` is one word for your program, `Outcome.detail` a sentence for
a person or a model to read. The common ones:

| Status | Meaning | What to do |
|---|---|---|
| `signed_in` | Signed in | Go on |
| `filled` | It was sent and the page moved on | Look at the page to see whether it is signed in |
| `unconfirmed` | The page no longer asks, but does not show that it is signed in | Look at the page |
| `not_accepted`, `second_step_needed` | The site still asks for something | Read `detail`. Do not send the same login again |
| `needs_choice` | Several accounts or browsers fit | Ask the person which |
| `needs_human` | A person has to finish it in the open window | Ask them, then `complete_sign_in` |
| `denied`, `off`, `refused`, `not_allowed` | They said no, or it is not allowed there | Do not retry. Tell them |
| `no_answer`, `unavailable` | Nobody answered in time, or nobody could be asked | Tell them. Ask before trying again |

There are others, and new ones may come: treat a status you do not know as not
signed in, and show `detail`.

Two exceptions, both an `AgentAuthError` whose text is safe to show to an agent:
`Refused`, when the daemon would not take the call (a malformed address, an
unknown session), and `Unreachable`, when it did not answer. With
`Unreachable.may_be_waiting` the request may still be on the phone, so do not
send it again before asking.
