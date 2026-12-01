#!/bin/bash
# Install agent-auth so the broker runs as its own operating-system user.
# Read docs/SEPARATE_USER.md first; it explains what this buys and what it does not.
#
#   sudo scripts/install-separate-user.sh                 install for the user who ran sudo
#   sudo scripts/install-separate-user.sh --user alice    install for another login user
#   sudo scripts/install-separate-user.sh --migrate       also copy that user's existing ~/.agent-auth state
#   sudo scripts/install-separate-user.sh --uninstall     remove the rule and config (keeps the vault)
#
# What it does, all of it visible below:
#   1. creates a service account that cannot log in
#   2. installs the code into a root-owned directory
#   3. writes a token for the agent's tools, and the config that points at the broker
#   4. adds ONE sudoers line: the login user may start the daemon as the service account
set -euo pipefail

LOGIN_USER="${SUDO_USER:-}"
PREFIX="/opt/agent-auth"
CONFIG_DIR="/etc/agent-auth"
SUDOERS="/etc/sudoers.d/agent-auth"
PORT="19876"
MIGRATE=0
UNINSTALL=0
SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)" in
  Darwin) SERVICE_USER="_agentauth"; SERVICE_HOME="/var/db/agent-auth" ;;
  Linux)  SERVICE_USER="agentauth";  SERVICE_HOME="/var/lib/agent-auth" ;;
  *) echo "Unsupported system: $(uname -s)" >&2; exit 1 ;;
esac

while [ $# -gt 0 ]; do
  case "$1" in
    --user) LOGIN_USER="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --migrate) MIGRATE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" = "0" ] || { echo "Run this with sudo." >&2; exit 1; }
BINARY="$PREFIX/bin/agent-auth"

if [ "$UNINSTALL" = "1" ]; then
  rm -f "$SUDOERS" "$CONFIG_DIR/client.json" "$CONFIG_DIR/client.token"
  rmdir "$CONFIG_DIR" 2>/dev/null || true
  rm -rf "$PREFIX"
  echo "Removed the sudoers rule, the config and $PREFIX."
  echo "The vault and keys are still in $SERVICE_HOME, owned by $SERVICE_USER. Delete them yourself if you mean to."
  exit 0
fi

[ -n "$LOGIN_USER" ] && [ "$LOGIN_USER" != "root" ] || { echo "Say which login user the agent runs as: --user NAME" >&2; exit 1; }
id "$LOGIN_USER" >/dev/null 2>&1 || { echo "No such user: $LOGIN_USER" >&2; exit 1; }
case "$LOGIN_USER$PREFIX$PORT" in *[!A-Za-z0-9_./-]*) echo "Unexpected characters in --user, --prefix or --port." >&2; exit 1 ;; esac
LOGIN_GROUP="$(id -gn "$LOGIN_USER")"
LOGIN_HOME="$(eval echo "~$LOGIN_USER")"

echo "==> 1/4 service account $SERVICE_USER"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  if [ "$(uname -s)" = "Darwin" ]; then
    # A hidden account with no password and no shell. Ids below 500 do not
    # appear in the login window.
    NEXT_ID=401
    while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$NEXT_ID" \
       || dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$NEXT_ID"; do
      NEXT_ID=$((NEXT_ID + 1))
    done
    dscl . -create "/Groups/$SERVICE_USER"
    dscl . -create "/Groups/$SERVICE_USER" PrimaryGroupID "$NEXT_ID"
    dscl . -create "/Users/$SERVICE_USER"
    dscl . -create "/Users/$SERVICE_USER" UniqueID "$NEXT_ID"
    dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$NEXT_ID"
    dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
    dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory "$SERVICE_HOME"
    dscl . -create "/Users/$SERVICE_USER" RealName "agent-auth broker"
    dscl . -create "/Users/$SERVICE_USER" IsHidden 1
    dscl . -create "/Users/$SERVICE_USER" Password '*'
  else
    useradd --system --user-group --home-dir "$SERVICE_HOME" --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
fi
SERVICE_GROUP="$(id -gn "$SERVICE_USER")"
mkdir -p "$SERVICE_HOME/.agent-auth"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$SERVICE_HOME"
chmod 700 "$SERVICE_HOME" "$SERVICE_HOME/.agent-auth"

echo "==> 2/4 code in $PREFIX (owned by root)"
PYTHON="$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3)"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "Python 3.11 or newer is needed; found $("$PYTHON" --version)." >&2; exit 1; }
rm -rf "$PREFIX"
"$PYTHON" -m venv "$PREFIX"
# A copy, not an editable install: the running code must not live in a
# directory the login user can write to.
"$PREFIX/bin/pip" install --quiet --disable-pip-version-check "$SOURCE"
chown -R root "$PREFIX"
chmod -R go-w "$PREFIX"
[ -x "$BINARY" ] || { echo "Install failed: $BINARY is missing." >&2; exit 1; }

echo "==> 3/4 token and config in $CONFIG_DIR"
mkdir -p "$CONFIG_DIR"
chown root "$CONFIG_DIR"; chmod 755 "$CONFIG_DIR"
umask 077
TOKEN_FILE="$SERVICE_HOME/.agent-auth/daemon.token"
if [ ! -s "$TOKEN_FILE" ]; then
  "$PREFIX/bin/python" -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$TOKEN_FILE"
fi
chown "$SERVICE_USER:$SERVICE_GROUP" "$TOKEN_FILE"; chmod 600 "$TOKEN_FILE"
# The agent's copy. It opens the agent-level API only; administration needs a
# second token that stays in the service account's directory.
cp "$TOKEN_FILE" "$CONFIG_DIR/client.token"
chown "$LOGIN_USER:$LOGIN_GROUP" "$CONFIG_DIR/client.token"; chmod 600 "$CONFIG_DIR/client.token"
umask 022
printf '{"service_user": "%s", "binary": "%s", "port": %s}\n' "$SERVICE_USER" "$BINARY" "$PORT" > "$CONFIG_DIR/client.json"
chown root "$CONFIG_DIR/client.json"; chmod 644 "$CONFIG_DIR/client.json"

echo "==> 4/4 sudoers rule (start the daemon, nothing else)"
TMP="$(mktemp)"
cat > "$TMP" <<RULE
# agent-auth: $LOGIN_USER may start the broker as $SERVICE_USER, with a clean
# environment, and may run nothing else as that user without a password.
Defaults!$BINARY env_reset, !setenv
$LOGIN_USER ALL=($SERVICE_USER) NOPASSWD: $BINARY serve
RULE
if [ "$(uname -s)" = "Linux" ]; then
  # So the hand-off window can open on your screen (X11). You also need:
  #   xhost +SI:localuser:$SERVICE_USER
  echo "Defaults!$BINARY env_keep += \"DISPLAY\"" >> "$TMP"
fi
visudo -cf "$TMP" >/dev/null || { rm -f "$TMP"; echo "The sudoers rule did not validate; nothing was installed there." >&2; exit 1; }
install -m 0440 -o root "$TMP" "$SUDOERS"
rm -f "$TMP"

if [ "$MIGRATE" = "1" ] && [ -d "$LOGIN_HOME/.agent-auth" ]; then
  echo "==> copying existing state from $LOGIN_HOME/.agent-auth"
  echo "    NOTE: those files were writable by $LOGIN_USER until now. If an agent with a shell has"
  echo "    already run as $LOGIN_USER, check 'devices' afterwards for approvers you do not recognise."
  for f in vault.json devices.json broker_key.pem policy.toml audit.jsonl sync.json sync_key.pem peers.json; do
    if [ -f "$LOGIN_HOME/.agent-auth/$f" ] && [ ! -e "$SERVICE_HOME/.agent-auth/$f" ]; then
      cp "$LOGIN_HOME/.agent-auth/$f" "$SERVICE_HOME/.agent-auth/$f"
      chown "$SERVICE_USER:$SERVICE_GROUP" "$SERVICE_HOME/.agent-auth/$f"; chmod 600 "$SERVICE_HOME/.agent-auth/$f"
    fi
  done
fi

cat <<DONE

Installed. The broker now runs as $SERVICE_USER; its files are in $SERVICE_HOME.

  Check it, as $LOGIN_USER:      $BINARY doctor
  Administer it (asks for your password):
                                 sudo -H -u $SERVICE_USER $BINARY vault add https://example.com
                                 sudo -H -u $SERVICE_USER $BINARY pair --relay https://your-relay
  Point the agent's MCP config at: $BINARY

Type the full path. An "agent-auth" on your PATH could have been put there by the agent.
DONE
