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
scripts/install-separate-user.sh --user "$AGENT" >/dev/null
B=/opt/agent-auth/bin/agent-auth
as_agent() { su "$AGENT" -s /bin/bash -c "cd /tmp && $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
cleanup() { pkill -u agentauth -f 'agent-auth serve' 2>/dev/null || true; }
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
if scripts/install-separate-user.sh --user "$AGENT" --python "$OWNED/bin/python3" >/tmp/aa-install.log 2>&1; then
  fail "the installer accepted a Python the agent can modify"
fi
grep -q "Refusing" /tmp/aa-install.log || fail "the installer failed for another reason: $(tail -1 /tmp/aa-install.log)"
[ ! -e "$RAN" ] || fail "the installer ran a Python the agent can modify, in order to reject it"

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
PATH="$OWNED/bin:$PATH" "$SRC/scripts/install-separate-user.sh" --user "$AGENT" >/tmp/aa-install.log 2>&1 \
  || fail "install from an agent-owned source tree failed: $(tail -3 /tmp/aa-install.log)"
[ ! -e "$RAN" ] || fail "the installer ran a program from the caller's PATH that the agent owns"
[ -s /tmp/aa-build-uid ] || fail "the build hook did not run, so this check proved nothing"
[ "$(cat /tmp/aa-build-uid)" = "$(id -u agentauth)" ] || fail "package build code ran as uid $(cat /tmp/aa-build-uid), not as the service account"
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after installing through the service account"
rm -rf "$OWNED" "$SRC" /tmp/aa-build-uid
scripts/install-separate-user.sh --user "$AGENT" >/dev/null
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after reinstall"

# --migrate carries the whole pairing across: the broker's identity (two files)
# and the relay it reaches the phone through. Missing any one, the phone you
# already paired would stop receiving requests.
cleanup
S=/var/lib/agent-auth/.agent-auth
A="$(eval echo "~$AGENT")/.agent-auth"
rm -rf "$A" "$S/broker.json" "$S/broker_key.pem" "$S/relay.json"
as_agent "/opt/agent-auth/venv/bin/python -I -c 'from pathlib import Path; from agent_auth import state; h = Path.home() / \".agent-auth\"; h.mkdir(); state.load_identity(h); state.save_relay_config(h, {\"base_url\": \"http://relay.invalid\", \"mailbox_id\": \"m\", \"broker_token\": \"t\"})'"
scripts/install-separate-user.sh --user "$AGENT" --migrate >/dev/null
for f in broker.json broker_key.pem relay.json; do
  cmp -s "$A/$f" "$S/$f" || fail "--migrate did not carry $f across"
  [ "$(stat -c %U "$S/$f")" = "agentauth" ] || fail "$f was migrated but is not owned by the service account"
done
rm -rf "$A"

echo "separate-user mode: all checks passed"
