#!/bin/bash
# End-to-end check of separate-user mode on Linux. Needs root, creates real
# accounts, so it is run in CI and in throwaway machines, not by pytest.
#
# It plays the agent: a login user with a shell, trying each thing the mode
# is meant to stop.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 1; }

AGENT=aa-test-agent
id "$AGENT" >/dev/null 2>&1 || useradd -m "$AGENT"
scripts/install-separate-user.sh --user "$AGENT" --no-relay >/dev/null
B=/opt/agent-auth/bin/agent-auth
as_agent() { su "$AGENT" -s /bin/bash -c "cd /tmp && $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
cleanup() {
  pkill -u agentauth -f 'agent-auth serve' 2>/dev/null || true
  pkill -u agentauthrelay -f agent-auth-relay 2>/dev/null || true
  [ -f /usr/local/bin/tailscale.aa-test ] && rm -f /usr/local/bin/tailscale /usr/local/bin/tailscale.aa-test
  return 0
}
trap cleanup EXIT

as_agent "$B doctor" || fail "doctor reports a problem on a clean install"

as_agent "cat /var/lib/agent-auth/.agent-auth/daemon.token" 2>/dev/null && fail "agent can read the broker's files"
as_agent "ls /var/lib/agent-auth" 2>/dev/null && fail "agent can list the broker's home"
as_agent "touch /opt/agent-auth/bin/planted" 2>/dev/null && fail "agent can write next to the broker's program"
as_agent "sudo -n -u agentauth /bin/sh -c id" 2>/dev/null && fail "agent can run a shell as the broker"
as_agent "sudo -n -H -u agentauth $B vault list" 2>/dev/null && fail "agent can administer the broker without a password"
as_agent "sudo -n -H -u agentauth $B serve --anything" 2>/dev/null && fail "agent can pass extra arguments to the daemon"

# The agent's tools start the daemon, and it runs as the service user with
# its own state directory even if the agent tries to point it elsewhere.
as_agent "AGENT_AUTH_HOME=/tmp/aa-evil AGENT_AUTH_LOGIN_HEADLESS=0 /opt/agent-auth/venv/bin/python -c 'from agent_auth.ensure import ensure_daemon; ensure_daemon()'"
[ "$(ps -o user= -p "$(pgrep -u agentauth -f 'agent-auth serve' | head -1)" | tr -d ' ')" = "agentauth" ] || fail "daemon is not running as the service user"
# The client, running as the agent, may create that directory for its own log.
# What matters is that the broker put nothing of its own there.
if [ -e /tmp/aa-evil ] && find /tmp/aa-evil -user agentauth | grep -q .; then fail "the daemon followed the agent's AGENT_AUTH_HOME"; fi
[ -d /var/lib/agent-auth/.agent-auth/profiles ] || fail "the daemon did not use the service user's state directory"
# Its log is its own, not something the agent can read or rewrite.
sudo -u agentauth test -s /var/lib/agent-auth/.agent-auth/daemon.log || fail "the daemon wrote no log in its own directory"
if find /tmp/aa-evil "$(eval echo "~$AGENT")/.agent-auth" -name daemon.log 2>/dev/null | grep -q .; then
  fail "the daemon's log was written where the agent can reach it"
fi

as_agent "$B status" >/dev/null || fail "agent cannot reach the daemon with its token"
# status starts the daemon if it is down, as the docs say.
pkill -u agentauth -f 'agent-auth serve'; sleep 1
as_agent "$B status" >/dev/null || fail "status did not start the daemon"
code=$(as_agent "curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST -H \"Authorization: Bearer \$(cat /etc/agent-auth/client.token)\" -H 'Content-Type: application/json' -d '{\"url\":\"https://a.example\"}' http://127.0.0.1:19876/sessions/demo/passkey")
[ "$code" = "401" ] || fail "the agent's token opened an administrator call (got $code)"

# A hand-off window would be invisible in this mode. With no approver app to
# send the page to, say so at once; never wait for nobody.
rm -f /var/lib/agent-auth/.agent-auth/relay.json
said=$(as_agent "curl -s --noproxy '*' -m 20 -X POST -H \"Authorization: Bearer \$(cat /etc/agent-auth/client.token)\" -H 'Content-Type: application/json' -d '{\"url\":\"https://a.example\"}' http://127.0.0.1:19876/sessions/demo/sign-in")
echo "$said" | grep -q '"ok":false' && echo "$said" | grep -q "cannot be shown" || fail "sign-in in separate-user mode did not refuse plainly: $said"

# An administrator (sudo for anything, with a password) is the usual Mac
# owner. That must not read as "administration needs no password".
echo "$AGENT ALL=(ALL) ALL" > /etc/sudoers.d/aa-test-admin && chmod 440 /etc/sudoers.d/aa-test-admin
as_agent "$B doctor" >/tmp/aa-doctor.log 2>&1 || { rm -f /etc/sudoers.d/aa-test-admin; fail "doctor reports a problem for an admin who needs a password: $(grep PROBLEM /tmp/aa-doctor.log)"; }
# And one who really can administer without a password must be told.
echo "$AGENT ALL=(agentauth) NOPASSWD: /opt/agent-auth/bin/agent-auth" > /etc/sudoers.d/aa-test-admin
as_agent "$B doctor" >/tmp/aa-doctor.log 2>&1 && { rm -f /etc/sudoers.d/aa-test-admin; fail "doctor missed administration without a password"; }
grep -q "administration commands run without a password" /tmp/aa-doctor.log || { rm -f /etc/sudoers.d/aa-test-admin; fail "doctor failed for another reason: $(grep PROBLEM /tmp/aa-doctor.log)"; }
rm -f /etc/sudoers.d/aa-test-admin

# A config the agent could have written must not be believed.
mkdir -p /tmp/aa-fake && printf '{"service_user":"root","binary":"/bin/sh","port":1}' > /tmp/aa-fake/client.json
chown -R "$AGENT" /tmp/aa-fake
as_agent "AGENT_AUTH_SYSTEM_CONFIG=/tmp/aa-fake $B status" 2>/dev/null && fail "an agent-written config was accepted"
rm -rf /tmp/aa-fake /tmp/aa-evil

# An interpreter the agent can modify must be refused: the broker would run
# it, and import its standard library, as the service account.
cleanup
OWNED=/tmp/aa-owned-python
rm -rf "$OWNED" && mkdir -p "$OWNED/bin"
RAN=/tmp/aa-ran
rm -f "$RAN"
printf '#!/bin/sh\ntouch %s\nexec /usr/bin/python3 "$@"\n' "$RAN" > "$OWNED/bin/python3" && chmod +x "$OWNED/bin/python3"
chown -R "$AGENT" "$OWNED"
if scripts/install-separate-user.sh --user "$AGENT" --no-relay --python "$OWNED/bin/python3" >/tmp/aa-install.log 2>&1; then
  fail "the installer accepted a Python the agent can modify"
fi
grep -q "Refusing" /tmp/aa-install.log || fail "the installer failed for another reason: $(tail -1 /tmp/aa-install.log)"
[ ! -e "$RAN" ] || fail "the installer ran a Python the agent can modify, in order to reject it"
# An install that fails leaves the one that was there, whole.
grep -q "back in place" /tmp/aa-install.log && [ ! -e /opt/agent-auth.previous ] || fail "a failed install did not put the old version back"
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after a failed install"

# The installer is root. Nothing the agent could have planted may run as root
# during it: not a tool found through the caller's PATH, and not the package's
# own build code.
for tool in chown tar mktemp id uv python3.13; do
  printf '#!/bin/sh\ntouch %s\nexit 1\n' "$RAN" > "$OWNED/bin/$tool" && chmod +x "$OWNED/bin/$tool"
done
SRC=/tmp/aa-src
rm -rf "$SRC" /tmp/aa-build-uid && mkdir "$SRC"
tar --exclude ./.git --exclude ./.venv --exclude ./apps --exclude node_modules -cf - . | tar -C "$SRC" -xf -
cat > "$SRC/setup.py" <<'PY'
import os, setuptools
open("/tmp/aa-build-uid", "w").write(str(os.getuid()))
setuptools.setup()
PY
chown -R "$AGENT" "$SRC" "$OWNED"
# Meanwhile a program is left in the broker's account, as if that had been taken
# over. It looks for anything of the install it could change: root runs it next.
rm -f /tmp/aa-writable
sudo -u agentauth sh -c 'cd /; while :; do find /tmp/agent-auth-build.* /opt/agent-auth /opt/agent-auth.previous ! -type l -writable -print 2>/dev/null >> /tmp/aa-writable; sleep 0.2; done' &
sleep 1; [ -e /tmp/aa-writable ] || fail "the program in the broker's account did not start, so this check proves nothing"
# In the loosest surroundings: what is made in /opt inherits full rights for everyone, and for the agent by name.
opt_acl() { python3 - "$@" <<'PY'
import os, struct, sys
if sys.argv[1] == "open":
    os.setxattr("/opt", "system.posix_acl_default", struct.pack("<I" + "HHI" * 5, 2, *(v for tag, who in ((1, -1), (2, int(sys.argv[2])), (4, -1), (16, -1), (32, -1)) for v in (tag, 7, who & 0xFFFFFFFF))))
else:
    os.removexattr("/opt", "system.posix_acl_default")
PY
}
opt_acl open "$(id -u "$AGENT")" || fail "no access control lists here, so this check proves nothing"
(umask 0; PATH="$OWNED/bin:$PATH" "$SRC/scripts/install-separate-user.sh" --user "$AGENT" --no-relay) >/tmp/aa-install.log 2>&1 \
  || fail "install from an agent-owned source tree failed: $(tail -3 /tmp/aa-install.log)"
opt_acl drop
[ -z "$(find /opt/agent-auth -type d -exec ls -ld {} + | grep "^[^ ]*+")" ] || fail "the access control list of the folder above is still on what was installed"
pkill -U agentauth -f aa-writable || fail "the program in the broker's account did not last"
[ ! -s /tmp/aa-writable ] || fail "the broker's account could change what the installer builds or runs: $(sort -u /tmp/aa-writable | head -3)"
rm -f /tmp/aa-writable
[ ! -e "$RAN" ] || fail "the installer ran a program from the caller's PATH that the agent owns"
[ -s /tmp/aa-build-uid ] || fail "the build hook did not run, so this check proved nothing"
[ "$(cat /tmp/aa-build-uid)" = "$(id -u agentauthbuild)" ] || fail "package build code ran as uid $(cat /tmp/aa-build-uid), not as the build account"
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after installing through the build account"
rm -rf "$OWNED" "$SRC" /tmp/aa-build-uid
# A broker that is running is stopped: it would go on with the old code for days.
START="/opt/agent-auth/venv/bin/python -I -c 'from agent_auth.ensure import ensure_daemon; ensure_daemon()'"
as_agent "$START"
OLD="$(pgrep -u agentauth -f 'agent-auth serve' | head -1)"
scripts/install-separate-user.sh --user "$AGENT" --no-relay >/dev/null
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after reinstall"
[ ! -e "/proc/$OLD" ] || fail "the old broker still runs after an upgrade"
as_agent "$START" || fail "the broker does not start after an upgrade"

# --migrate carries the whole pairing across: the broker's identity (two files)
# and the relay it reaches the phone through. Missing any one, the phone you
# already paired would stop receiving requests.
cleanup
S=/var/lib/agent-auth/.agent-auth
A="$(eval echo "~$AGENT")/.agent-auth"
rm -rf "$A" "$S/broker.json" "$S/broker_key.pem" "$S/relay.json"
as_agent "/opt/agent-auth/venv/bin/python -I -c 'from pathlib import Path; from agent_auth import state; h = Path.home() / \".agent-auth\"; h.mkdir(); state.load_identity(h); state.save_relay_config(h, {\"base_url\": \"http://relay.invalid\", \"mailbox_id\": \"m\", \"broker_token\": \"t\"})'"
scripts/install-separate-user.sh --user "$AGENT" --no-relay --migrate >/dev/null
for f in broker.json broker_key.pem relay.json; do
  cmp -s "$A/$f" "$S/$f" || fail "--migrate did not carry $f across"
  [ "$(stat -c %U "$S/$f")" = "agentauth" ] || fail "$f was migrated but is not owned by the service account"
done
rm -rf "$A"

# --- The relay: installed with the rest, started as an account of its own. ---
# Tailscale is played by a stand-in at one of the fixed places the installer
# looks (never PATH). It records what it was asked to do.
[ -e /usr/local/bin/tailscale ] && fail "this machine has a real /usr/local/bin/tailscale; not replacing it"
TSLOG=/tmp/aa-tailscale.log; rm -f "$TSLOG"
cat > /usr/local/bin/tailscale <<SH
#!/bin/sh
echo "\$*" >> $TSLOG
if [ "\$1" = status ]; then echo '{"BackendState":"Running","Self":{"DNSName":"aa-test.tail0.ts.net."},"CertDomains":["aa-test.tail0.ts.net"]}'; exit 0; fi
if [ "\$1 \$2" = "serve status" ]; then echo '{}'; exit 0; fi
exit 0
SH
chmod 755 /usr/local/bin/tailscale; touch /usr/local/bin/tailscale.aa-test; touch "$TSLOG"; chmod 666 "$TSLOG"
R=/var/lib/agent-auth-relay
scripts/install-separate-user.sh --user "$AGENT" >/tmp/aa-install.log 2>&1 || fail "install with the relay failed: $(tail -3 /tmp/aa-install.log)"
grep -q "phones reach the relay at https://aa-test.tail0.ts.net:8443" /tmp/aa-install.log || fail "the installer did not set up the HTTPS address: $(tail -5 /tmp/aa-install.log)"
grep -q -- "serve --bg --https=8443 http://127.0.0.1:8787" "$TSLOG" || fail "tailscale serve was not pointed at the loopback relay"
UNIT=/etc/systemd/system/agent-auth-relay.service
[ -f "$UNIT" ] || fail "no service definition for the relay"
grep -q "^User=agentauthrelay$" "$UNIT" || fail "the relay service does not run as its own account"
if [ -d /run/systemd/system ]; then
  systemctl is-enabled --quiet agent-auth-relay.service || fail "the relay is not enabled at boot"
  systemctl is-active --quiet agent-auth-relay.service || fail "the relay was not started"
  restart_relay() { systemctl restart agent-auth-relay.service; }
else
  # A machine without systemd (a container): start it exactly as the unit says.
  start_by_hand() {
    # shellcheck disable=SC2046
    (cd / && sudo -u agentauthrelay /usr/bin/env -i $(sed -n 's/^Environment="\(.*\)"$/\1/p' "$UNIT") \
      $(sed -n 's/^ExecStart=//p' "$UNIT") >/dev/null 2>&1 &)
  }
  restart_relay() { pkill -u agentauthrelay -f agent-auth-relay 2>/dev/null || true; sleep 1; start_by_hand; }
  start_by_hand
fi
up() { for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null http://127.0.0.1:8787/healthz && return 0; sleep 0.2; done; return 1; }
up || fail "the relay does not answer on loopback"
pgrep -u agentauthrelay -f agent-auth-relay >/dev/null || fail "the relay is not running as its own account"
/opt/agent-auth/venv/bin/python -I -c 'import sys
from agent_auth import relay_service as r
lan = r._lan_address()
sys.exit(1 if lan and r._answers(lan, 8787) else 0)' || fail "the relay answers on the machine's ordinary network address"

# The agent can reach the relay (anyone on the machine can) but holds no token
# for it, and can read neither account's copy.
as_agent "cat $R/admin.token" 2>/dev/null && fail "agent can read the relay's admin token"
as_agent "ls $R" 2>/dev/null && fail "agent can list the relay's directory"
code=$(as_agent "curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8787/v1/mailboxes")
[ "$code" = "403" ] || fail "the agent could create a mailbox without the admin token (got $code)"
cmp -s "$R/admin.token" /var/lib/agent-auth/.agent-auth/relay-admin.token || fail "the broker's copy of the admin token differs"
[ "$(stat -c '%U %a' "$R/admin.token")" = "agentauthrelay 600" ] || fail "the relay's token has the wrong owner or mode"
[ "$(stat -c '%U %a' /var/lib/agent-auth/.agent-auth/relay-admin.token)" = "agentauth 600" ] || fail "the broker's token copy has the wrong owner or mode"
grep -q "$(cat "$R/admin.token")" "$UNIT" /etc/agent-auth/relay.json && fail "the admin token is written where every user can read it"
sudo -u agentauthrelay test -r /var/lib/agent-auth/.agent-auth 2>/dev/null && fail "the relay account can read the broker's files"

# `pair` with no arguments: the phone is told the HTTPS address, the broker
# keeps the loopback one for itself. Nobody scans, so it is cut short.
S=/var/lib/agent-auth/.agent-auth
rm -f "$S/relay.json"
OFFER_OF='import sys, json, base64
for line in sys.stdin:
    if line.startswith("agentauth://pair#"):
        raw = line.strip().split("#", 1)[1]
        print(json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))["relay"])'
pair_once() { (cd / && timeout 6 sudo -H -u agentauth "$B" pair 2>&1 || true) | python3 -c "$OFFER_OF"; }
[ "$(pair_once)" = "https://aa-test.tail0.ts.net:8443" ] || fail "pair with no arguments did not offer the relay's HTTPS address"
box() { python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["mailbox_id"], c.get("local_url"))' "$S/relay.json"; }
FIRST="$(box)"
[ "${FIRST#* }" = "http://127.0.0.1:8787" ] || fail "the broker was not given the loopback address for its own use"
# A restart keeps the mailbox, so a paired phone keeps working.
restart_relay; up || fail "the relay did not come back after a restart"
pair_once >/dev/null
[ "$(box)" = "$FIRST" ] || fail "the mailbox did not survive a relay restart"

# doctor: the relay is up and not on the ordinary network. The stand-in's
# HTTPS name does not exist, and doctor must say so and not pass.
as_agent "$B doctor" >/tmp/aa-doctor.log 2>&1 && fail "doctor passed although the relay's HTTPS address does not answer"
grep -q "ok       the relay is running" /tmp/aa-doctor.log || fail "doctor did not see the running relay: $(cat /tmp/aa-doctor.log)"
[ "$(grep -c PROBLEM /tmp/aa-doctor.log)" = "1" ] && grep -q "PROBLEM  https://aa-test.tail0.ts.net:8443 does not answer" /tmp/aa-doctor.log \
  || fail "doctor reported something else: $(grep PROBLEM /tmp/aa-doctor.log)"
pkill -u agentauthrelay -f agent-auth-relay 2>/dev/null || true
[ -d /run/systemd/system ] && systemctl stop agent-auth-relay.service
sleep 1
as_agent "$B doctor" >/tmp/aa-doctor.log 2>&1 || true
grep -q "PROBLEM  the relay does not answer" /tmp/aa-doctor.log || fail "doctor did not notice the relay is down"

# The installer is root, and each service account owns a directory it could
# fill with links. Root must not follow one: a chown through a link hands the
# target to that account, a read through one copies it out to the agent.
CANARY=/etc/aa-canary
echo "root-only-secret" > "$CANARY"; chmod 600 "$CANARY"
sudo -u agentauthrelay /bin/sh -c "rm -f $R/admin.token && ln -s $CANARY $R/admin.token"
sudo -u agentauth /bin/sh -c "rm -f $S/daemon.token && ln -s $CANARY $S/daemon.token"
scripts/install-separate-user.sh --user "$AGENT" >/tmp/aa-install.log 2>&1 || true
[ "$(stat -c '%U %a' "$CANARY")" = "root 600" ] || fail "re-running the installer handed a root-owned file to a service account"
[ "$(cat "$CANARY")" = "root-only-secret" ] || fail "re-running the installer overwrote a root-owned file through a link"
grep -q "root-only-secret" /etc/agent-auth/client.token 2>/dev/null && fail "the installer copied a root-only file to where the agent can read it"
sudo -u agentauthrelay rm -f "$R/admin.token"; sudo -u agentauth rm -f "$S/daemon.token"
rm -f "$CANARY"
[ -d /run/systemd/system ] && systemctl stop agent-auth-relay.service || pkill -u agentauthrelay -f agent-auth-relay 2>/dev/null || true

# Without Tailscale the install still completes, and says what is missing.
rm -f /usr/local/bin/tailscale /usr/local/bin/tailscale.aa-test
scripts/install-separate-user.sh --user "$AGENT" >/tmp/aa-install.log 2>&1 || fail "install without Tailscale failed outright"
grep -q "Tailscale is not installed" /tmp/aa-install.log || fail "the installer did not say Tailscale is missing"
(cd / && sudo -H -u agentauth "$B" pair 2>&1 || true) | grep -q "no HTTPS address" || fail "pair did not explain the missing HTTPS address"
# --uninstall takes the service away again.
scripts/install-separate-user.sh --uninstall >/dev/null
[ ! -e "$UNIT" ] && [ ! -e /etc/agent-auth/relay.json ] || fail "--uninstall left the relay service behind"

echo "separate-user mode: all checks passed"
