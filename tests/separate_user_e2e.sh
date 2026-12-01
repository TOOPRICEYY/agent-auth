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

as_agent "$B status" >/dev/null || fail "agent cannot reach the daemon with its token"
code=$(as_agent "curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST -H \"Authorization: Bearer \$(cat /etc/agent-auth/client.token)\" -H 'Content-Type: application/json' -d '{\"url\":\"https://a.example\"}' http://127.0.0.1:19876/sessions/demo/passkey")
[ "$code" = "401" ] || fail "the agent's token opened an administrator call (got $code)"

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
printf '#!/bin/sh\nexec /usr/bin/python3 "$@"\n' > "$OWNED/bin/python3" && chmod +x "$OWNED/bin/python3"
chown -R "$AGENT" "$OWNED"
if scripts/install-separate-user.sh --user "$AGENT" --python "$OWNED/bin/python3" >/tmp/aa-install.log 2>&1; then
  fail "the installer accepted a Python the agent can modify"
fi
grep -q "Refusing" /tmp/aa-install.log || fail "the installer failed for another reason: $(tail -1 /tmp/aa-install.log)"
rm -rf "$OWNED"
scripts/install-separate-user.sh --user "$AGENT" >/dev/null
as_agent "$B doctor" >/dev/null || fail "doctor reports a problem after reinstall"

echo "separate-user mode: all checks passed"
