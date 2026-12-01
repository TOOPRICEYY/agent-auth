# agent-auth relay

The one network-facing piece. It exists because a phone cannot be reached
directly: something has to hold a message until the phone fetches it, and
something has to ask Apple or Google to wake the phone up.

It is a mailbox, not an authority. It never holds a key that can approve
anything, and the broker verifies every decision against the paired phone's
public key. A compromised relay can drop, delay or read messages (see "What the
relay can see" in docs/ARCHITECTURE.md); it cannot approve a login.

## Run

    pip install -e services/relay
    RELAY_ADMIN_TOKEN=$(openssl rand -hex 24) agent-auth-relay

or `docker build -t agent-auth-relay services/relay`.

Put it somewhere the phone and the broker can both reach: a tailnet address is
the simplest (nothing public), a small VPS behind TLS also works.

| Variable | Default | Meaning |
|---|---|---|
| `RELAY_HOST` | `127.0.0.1` | Listen address. |
| `RELAY_PORT` | `8787` | Listen port. |
| `RELAY_ADMIN_TOKEN` | unset | If set, creating a mailbox needs it as a bearer token. Set it on anything not private. |
| `RELAY_PUSH` | `expo` | `expo`, `ntfy` or `none`. |
| `NTFY_URL` | `https://ntfy.sh` | ntfy server, when `RELAY_PUSH=ntfy`. |

State is in memory. A restart drops pending requests, which simply time out on
the broker, and mailboxes, which means pairing again. Persisting mailboxes is
the first thing to add.

## API

Every call except creating a mailbox carries a bearer token: the broker's or
the device's, both issued when the mailbox is created.

| Method and path | Caller | Purpose |
|---|---|---|
| `POST /v1/mailboxes` | admin | Create a mailbox. Returns `mailbox_id`, `broker_token`, `device_token`. |
| `PUT /v1/mailboxes/{id}/push-target` | device | Register where to push: `{provider, target}`. |
| `POST /v1/mailboxes/{id}/pairing` | device | Send the device's two public keys (signing, encryption) and pairing proof. |
| `GET /v1/mailboxes/{id}/pairing?wait=25` | broker | Long-poll for that message. |
| `POST /v1/mailboxes/{id}/requests` | broker | Queue a signed approval request and push. |
| `GET /v1/mailboxes/{id}/requests` | device | Fetch pending requests. |
| `POST /v1/mailboxes/{id}/requests/{rid}/decision` | device | Post the signed decision. |
| `GET /v1/mailboxes/{id}/requests/{rid}/decision?wait=25` | broker | Long-poll for it. 204 if none yet. |
| `DELETE /v1/mailboxes/{id}/requests/{rid}` | broker | Withdraw a request. |
| `POST /v1/mailboxes/{id}/admin` | device | Queue a signed admin call (protocol/ADMIN.md). |
| `GET /v1/mailboxes/{id}/admin?wait=25` | broker | Long-poll for queued admin calls. 204 if none. |
| `POST /v1/mailboxes/{id}/admin/{cid}/result` | broker | Post the sealed, signed result. |
| `GET /v1/mailboxes/{id}/admin/{cid}/result?wait=25` | device | Long-poll for it; delivered once. |
