# agent-auth relay

The one network-facing piece. It exists because a phone cannot be reached
directly: something has to hold a message until the phone fetches it, and
something has to ask Apple or Google to wake the phone up.

It is a mailbox, not an authority. It never holds a key that can approve
anything, and the broker verifies every decision against the paired phone's
public key. A compromised relay can drop, delay or read messages (see "What the
relay can see" in docs/ARCHITECTURE.md); it cannot approve a login.

## Run

On the computer the broker runs on, `agent-auth relay install` (or the
separate-user installer) sets all of this up as a service; see
docs/GUIDE.md. By hand:

    pip install -e services/relay
    RELAY_ADMIN_TOKEN_FILE=~/.agent-auth-relay-token RELAY_STATE=~/.agent-auth-relay/mailboxes.json agent-auth-relay
    tailscale serve --bg --https=8443 http://127.0.0.1:8787

or `docker build -t agent-auth-relay services/relay`, behind your own TLS.

The phone needs HTTPS (iOS and Android refuse plain http from an app), so the
relay goes on loopback with an HTTPS front on the same machine. It refuses
any listen address that is neither loopback nor a Tailscale address unless
`RELAY_PUBLIC=1`.

| Variable | Default | Meaning |
|---|---|---|
| `RELAY_HOST` | `127.0.0.1` | Listen address: loopback or a Tailscale address. |
| `RELAY_PUBLIC` | unset | `1` allows any other address. Only with TLS terminated in front. |
| `RELAY_PORT` | `8787` | Listen port. |
| `RELAY_ADMIN_TOKEN_FILE` | unset | File holding the token that creating a mailbox needs. Preferred. |
| `RELAY_ADMIN_TOKEN` | unset | The same, in the environment. Without either, anyone who can reach the relay can create mailboxes. |
| `RELAY_STATE` | unset | File for the mailbox list (tokens hashed). Unset, mailboxes are lost on restart and phones must pair again. |
| `RELAY_PUSH` | `expo` | `expo`, `ntfy` or `none`. |
| `NTFY_URL` | `https://ntfy.sh` | ntfy server, when `RELAY_PUSH=ntfy`. |

Requests in flight are in memory only. A restart drops them; they time out on
the broker, which asks again.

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
