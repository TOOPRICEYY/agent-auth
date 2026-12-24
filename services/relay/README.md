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
| `RELAY_PUSH` | `expo` | `apns`, `expo`, `ntfy` or `none`, or several with commas (`apns,expo`). |
| `APNS_KEY_FILE` | unset | With `apns`: the `AuthKey_<KEY ID>.p8` from the Apple Developer account. Readable by the relay's account only. |
| `APNS_KEY_ID` | from the file name | The key's ten-character id. |
| `APNS_TEAM_ID` | unset | Your Apple team id. |
| `APNS_TOPIC` | unset | The app's bundle id, `com.gabrielprice.agentauth`. |
| `NTFY_URL` | `https://ntfy.sh` | ntfy server, when `RELAY_PUSH=ntfy`. |

### Push straight to Apple

`RELAY_PUSH=apns` sends to Apple's push service directly over HTTP/2, signed
with a token made from your APNs key: no Expo account, and nothing between
the relay and Apple. It runs both of Apple's environments, as providers
`apns` (TestFlight and App Store builds) and `apns-sandbox` (development
builds); the app registers under the one its build uses. A key made for
production only rings production builds.

The push is the same doorbell as every other provider: a title, a fixed
sentence and the request id. Set it up with

    agent-auth relay install --apns-key ~/Downloads/AuthKey_XXXXXXXXXX.p8 --apns-team TEAMID

or, in separate-user mode,

    sudo scripts/install-separate-user.sh --relay-apns-key ~/Downloads/AuthKey_XXXXXXXXXX.p8 --relay-apns-team TEAMID

Either copies the key into the relay's own directory (mode 600, owned by the
relay's account in separate-user mode) and remembers which key, team and
topic, so later runs without the options keep push on. The service definition
names the file, never its contents. Your downloaded copy can then be deleted.
If the key or team is wrong the relay still starts, logs why, and rings
nothing through Apple.

Requests in flight are in memory only. A restart drops them; they time out on
the broker, which asks again.

## API

Every call except creating a mailbox carries a bearer token: the broker's or
the device's, both issued when the mailbox is created.

| Method and path | Caller | Purpose |
|---|---|---|
| `POST /v1/mailboxes` | admin | Create a mailbox. Returns `mailbox_id`, `broker_token`, `device_token`. |
| `PUT /v1/mailboxes/{id}/push-target` | device | Register where to push: `{provider, target}`. Each approver registers its own; up to 8 are kept and every one is woken for a request. |
| `POST /v1/mailboxes/{id}/pairing` | device | Send the device's two public keys (signing, encryption) and pairing proof. |
| `GET /v1/mailboxes/{id}/pairing?wait=25` | broker | Long-poll for that message. At least once: kept for 2 minutes and offered again 5 s after each hand-out, so a poll left behind by a listener that has gone cannot swallow it. |
| `POST /v1/mailboxes/{id}/requests` | broker | Queue a signed approval request and push. |
| `GET /v1/mailboxes/{id}/requests?wait=25&seen=a,b` | device | Fetch pending requests. With `wait`, long-poll until their ids are others than those in `seen`: one came, or one was answered, withdrawn or ran out. Without it, at once. |
| `POST /v1/mailboxes/{id}/requests/{rid}/decision` | device | Post the signed decision. Up to 8 are kept per request, in order. |
| `GET /v1/mailboxes/{id}/requests/{rid}/decision?after=n&wait=25` | broker | Long-poll for decision number `n` (default 0), returned as `{envelope, index}`. 204 if none yet. Asking `after=n` says the first `n` were passed over (signed by a device that does not count, or not a decision), and the request is listed for the apps again. |
| `DELETE /v1/mailboxes/{id}/requests/{rid}` | broker | Withdraw a request. |
| `PUT /v1/mailboxes/{id}/streams/{sid}` | broker | Open a hand-off stream: `{expires_at}` (at most 15 minutes, 2 per mailbox). |
| `POST /v1/mailboxes/{id}/streams/{sid}/down` | broker | Replace the latest picture: `{seq, data}`, up to 1 MB. |
| `GET /v1/mailboxes/{id}/streams/{sid}/down?after=n&wait=20` | device | Long-poll for a picture newer than `n`. 404 once the stream is closed. |
| `POST /v1/mailboxes/{id}/streams/{sid}/up` | device | Queue one input message: `{seq, data}`, up to 4 KB, 64 queued. |
| `GET /v1/mailboxes/{id}/streams/{sid}/up?wait=25` | broker | Take every queued input message. |
| `DELETE /v1/mailboxes/{id}/streams/{sid}` | broker | Close the stream. |

Stream `data` is ciphertext the relay cannot read: both ends derive the keys
from one-time keys exchanged in a signed hand-off request and decision (see
`src/agent_auth/handoff.py`). The relay keeps only the newest picture, so a
slow phone skips frames instead of falling behind.
| `POST /v1/mailboxes/{id}/admin` | device | Queue a signed admin call (protocol/ADMIN.md): 202. With `?wait=20`, hold on for the answer and return it as `200 {envelope}`, one round trip instead of two; 202 if it did not come in time, then ask `/result`. |
| `GET /v1/mailboxes/{id}/admin?wait=25` | broker | Long-poll for queued admin calls. 204 if none. At least once: a call stays until its result is posted and is handed out again 5 s after each hand-out (up to 6 times); the broker accepts each call id once. |
| `POST /v1/mailboxes/{id}/admin/{cid}/result` | broker | Post the sealed, signed result. |
| `GET /v1/mailboxes/{id}/admin/{cid}/result?wait=25` | device | Long-poll for it. 204 if none yet. Kept for 5 minutes, so an answer lost on the way can be asked for again. |
