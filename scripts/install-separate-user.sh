#!/bin/bash
# Install agent-auth so the broker runs as its own operating-system user.
# Read docs/SEPARATE_USER.md first; it explains what this buys and what it does not.
#
#   sudo scripts/install-separate-user.sh                 install for the user who ran sudo
#   sudo scripts/install-separate-user.sh --user alice    install for another login user
#   sudo scripts/install-separate-user.sh --migrate       also copy that user's existing ~/.agent-auth state
#   sudo scripts/install-separate-user.sh --python PATH   use this interpreter (must not be writable by the user)
#   sudo scripts/install-separate-user.sh --lock-python   macOS: make the python.org Python root-only first (asks)
#   sudo scripts/install-separate-user.sh --uninstall     remove the rule, config and code (keeps the vault and the account)
#
# What it does, all of it visible below:
#   1. creates a service account that cannot log in
#   2. installs the code into a root-owned directory
#   3. writes a token for the agent's tools, and the config that points at the broker
#   4. adds ONE sudoers line: the login user may start the daemon as the service account
set -euo pipefail

# Under sudo, PATH can still be the caller's (macOS keeps it). Every bare
# command below would then be looked up in directories the login user owns,
# and run as root. Use the system's directories only; the caller's PATH is
# kept solely as a list of places to look for a Python, each checked before use.
CALLER_PATH="$PATH"
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
in_caller_path() { PATH="$CALLER_PATH" command -v "$1" || true; }

LOGIN_USER="${SUDO_USER:-}"
PREFIX="/opt/agent-auth"
CONFIG_DIR="/etc/agent-auth"
SUDOERS="/etc/sudoers.d/agent-auth"
PORT="19876"
MIGRATE=0
PYTHON_OVERRIDE=""
UNINSTALL=0
LOCK_PYTHON=0
FRAMEWORK=/Library/Frameworks/Python.framework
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
    --python) PYTHON_OVERRIDE="$2"; shift 2 ;;
    --migrate) MIGRATE=1; shift ;;
    --lock-python) LOCK_PYTHON=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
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
  if [ "$(uname -s)" = "Darwin" ]; then
    echo "The $SERVICE_USER account was kept, since it owns them. To remove both:"
    echo "  sudo rm -rf $SERVICE_HOME && sudo dscl . -delete /Users/$SERVICE_USER && sudo dscl . -delete /Groups/$SERVICE_USER"
  else
    echo "The $SERVICE_USER account was kept, since it owns them. To remove both: sudo userdel -r $SERVICE_USER"
  fi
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
# Two rules for this step.
#
# First, the interpreter matters as much as our own code. A virtual environment
# does not contain Python: it points at an interpreter and standard library
# that live elsewhere. If that elsewhere belongs to the login user (Homebrew,
# pyenv, uv, conda all install that way), an agent running as them can edit,
# say, json/__init__.py, and the broker will import it as the service account.
# So an interpreter is accepted only if the login user can change nothing in it.
#
# Second, this script is root, and nothing it has not verified may run as
# root. A candidate interpreter, uv, pip and the package's own build hooks are
# all programs that came from somewhere. They run as the service account: the
# most they would ever get anyway, since that is who the broker runs as. A
# program is not run at all, by anyone, while the login user could have
# replaced it.
cd /  # python puts the current directory on its import path; never the caller's
writable_by_login() {  # prints the first path under "$@" that $LOGIN_USER could change
  sudo -n -u "$LOGIN_USER" /usr/bin/env -i "$CHECK_PYTHON" - "$@" <<'PY'
import os, sys
for root in sys.argv[1:]:
    root = os.path.realpath(root)
    parent = root
    while True:  # replacing any directory above it would replace it too
        if os.access(parent, os.W_OK):
            print(parent); sys.exit(0)
        if parent == os.path.dirname(parent):
            break
        parent = os.path.dirname(parent)
    for base, dirs, files in os.walk(root):
        for name in [""] + files:
            path = os.path.join(base, name) if name else base
            if not os.path.islink(path) and os.access(path, os.W_OK):
                print(path); sys.exit(0)
PY
}
# Any Python can run the check itself; it only needs to exist. It runs as the
# login user, on their own files, so it is given nothing.
CHECK_PYTHON="$(in_caller_path python3)"
[ -x /usr/bin/python3 ] && CHECK_PYTHON=/usr/bin/python3
[ -n "$CHECK_PYTHON" ] || { echo "No python3 found to run the install checks." >&2; exit 1; }

# Not mktemp's default: under sudo that is root's own TMPDIR (on macOS a
# private per-user folder), which the service account cannot enter even to
# reach a directory it owns inside it.
BUILD="$(mktemp -d "$( [ -d /private/tmp ] && echo /private/tmp || echo /tmp )/agent-auth-build.XXXXXX")"
trap 'rm -rf "$BUILD"' EXIT
chown "$SERVICE_USER" "$BUILD"; chmod 700 "$BUILD"
PASS=""  # how to reach the package index, and nothing else, from the caller's environment
for var in HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE PIP_CERT; do
  if [ -n "${!var:-}" ]; then
    case "${!var}" in *[[:space:]]*) ;; *) PASS="$PASS $var=${!var}" ;; esac
  fi
done
as_service() {  # run "$@" as the service account, with a clean environment, in an empty directory
  # shellcheck disable=SC2086
  (cd "$BUILD" && sudo -n -H -u "$SERVICE_USER" /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    HOME="$BUILD" TMPDIR="$BUILD" $PASS "$@")
}
resolve() { realpath "$1" 2>/dev/null || readlink -f "$1"; }  # follow links to the real file
out_of_reach() {  # $1 = a program: the login user can change neither it nor any directory above it
  local real; real="$(resolve "$1")" || return 1
  [ -f "$real" ] || return 1
  # Asked as the login user, of the kernel, one path at a time. No walk: this
  # is about the file itself and what could be swapped in above it.
  local path="$real"
  while :; do
    if sudo -n -u "$LOGIN_USER" /usr/bin/env -i /bin/test -w "$path"; then return 1; fi
    [ "$path" = "/" ] && return 0
    path="$(dirname "$path")"
  done
}
# What of an interpreter the broker will actually load. A Python with a prefix
# of its own (python.org's framework, a standalone build) is checked whole.
# The system Python shares /usr with everything else, most of which the
# broker never touches, so there only Python's own directories are checked.
# The second list is worked out from where the program file is, not from what
# the interpreter says, so a doctored standard library cannot point elsewhere.
PROBE='import sys, sysconfig
base = sys.base_prefix
shared = base in ("/usr", "/usr/local")
paths = {sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib"), sysconfig.get_config_var("DESTSHARED")} if shared else {base}
print("\n".join(sorted(p for p in paths if p)))'
loaded_from() {  # $1 = real path of an interpreter; prints the directories to check, one per line
  as_service "$1" -I -c "$PROBE"
  local prefix; prefix="$(dirname "$(dirname "$1")")"
  case "$prefix" in
    /usr|/usr/local) for d in "$prefix"/lib/python3.*; do [ -d "$d" ] && echo "$d"; done ;;
    /) ;;
    *) echo "$prefix" ;;
  esac
  return 0
}
WHY=""
usable() {  # $1 = interpreter: out of the login user's reach, and new enough
  # Order matters: it is not run until its own file is known to be out of
  # reach, and then only as the service account.
  WHY="$LOGIN_USER can replace the program file or a directory above it"
  out_of_reach "$1" || return 1
  local real; real="$(resolve "$1")"
  WHY="older than 3.11, or it does not start"
  as_service "$real" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null || return 1
  local roots found
  roots="$(loaded_from "$real")" || return 1
  # shellcheck disable=SC2086
  found="$(IFS=$'\n'; writable_by_login $roots)"
  WHY="$LOGIN_USER can modify $found"
  [ -z "$found" ]
}
finish() {  # hand what the service account built to root, with nothing special left on it
  chown -hR root "$1"
  chmod -R a-s,go-w "$1"
}

rm -rf "$PREFIX"
mkdir -p "$PREFIX"
chown root "$PREFIX"; chmod 755 "$PREFIX"
PYTHON=""
REJECTED=""
if [ -n "$PYTHON_OVERRIDE" ] && ! usable "$PYTHON_OVERRIDE"; then
  echo "Refusing --python $PYTHON_OVERRIDE: $WHY." >&2
  rmdir "$PREFIX" 2>/dev/null || true
  exit 1
fi
if [ "$LOCK_PYTHON" = "1" ]; then
  if [ ! -d "$FRAMEWORK" ]; then
    echo "--lock-python: there is no $FRAMEWORK to lock." >&2
  else
    # python.org's installer leaves this group-writable by admin, so that any
    # administrator can pip-install into it without sudo. You are an admin,
    # so an agent running as you could change the broker's standard library.
    echo "    --lock-python: $FRAMEWORK will become owned by root:wheel and writable by root only."
    echo "    pip installs into that Python will then need sudo. Other Pythons are not touched."
    if [ -t 0 ]; then
      printf "    Go ahead? [y/N] "; read -r answer
      case "$answer" in y|Y|yes|YES) ;; *) echo "Not changed. Nothing was installed." >&2; rmdir "$PREFIX" 2>/dev/null || true; exit 1 ;; esac
    fi
    chown -R root:wheel "$FRAMEWORK"
    chmod -R go-w "$FRAMEWORK"
  fi
fi
SEEN=" "
FRAMEWORK_WRITABLE=0
for candidate in ${PYTHON_OVERRIDE:+"$PYTHON_OVERRIDE"} \
    /usr/bin/python3 /usr/local/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.11/bin/python3 \
    "$(in_caller_path python3.13)" "$(in_caller_path python3.12)" "$(in_caller_path python3.11)" "$(in_caller_path python3)"; do
  [ -n "$candidate" ] && [ -x "$candidate" ] || continue
  real="$(resolve "$candidate")"
  case "$SEEN" in *" $real "*) continue ;; esac  # the same Python under another name
  SEEN="$SEEN$real "
  if usable "$candidate"; then PYTHON="$real"; break; fi
  REJECTED="$REJECTED
    $real: $WHY"
  case "$real" in "$FRAMEWORK"/*) FRAMEWORK_WRITABLE=1 ;; esac
done
UV="$(in_caller_path uv)"
if [ -z "$PYTHON" ] && [ -n "$UV" ]; then
  if out_of_reach "$UV"; then
    # No suitable Python on the machine: fetch a standalone one into the
    # prefix. uv runs as the service account, then root takes ownership.
    echo "    no root-owned Python 3.11+ found; installing one into $PREFIX/python with uv"
    mkdir "$PREFIX/python"; chown "$SERVICE_USER" "$PREFIX/python"
    as_service "$(resolve "$UV")" python install 3.13 --install-dir "$PREFIX/python" --cache-dir "$BUILD/uv-cache" >/dev/null
    finish "$PREFIX/python"
    candidate="$(find "$PREFIX/python" -path '*/bin/python3.13' \( -type f -o -type l \) | head -1)"
    if [ -n "$candidate" ] && usable "$candidate"; then PYTHON="$(resolve "$candidate")"; fi
  else
    REJECTED="$REJECTED
    $UV: $LOGIN_USER can modify it, so it was not run to fetch a Python"
  fi
fi
if [ -z "$PYTHON" ]; then
  echo "No Python 3.11+ was found that $LOGIN_USER cannot modify." >&2
  [ -n "$REJECTED" ] && echo "Looked at and rejected:$REJECTED" >&2
  if [ "$FRAMEWORK_WRITABLE" = "1" ]; then
    echo "" >&2
    echo "The python.org Python is installed writable by the admin group, which $LOGIN_USER is in." >&2
    echo "Make it root-only and run this again, either yourself:" >&2
    echo "  sudo chown -R root:wheel $FRAMEWORK && sudo chmod -R go-w $FRAMEWORK" >&2
    echo "or by adding --lock-python to this command (it asks first)." >&2
  else
    echo "Install Python from python.org and use --lock-python, or name a root-owned one with --python PATH." >&2
  fi
  echo "Homebrew, pyenv and conda Pythons, and a uv installed by you, belong to you: an agent running" >&2
  echo "as you could change them, so they are neither used nor run here." >&2
  rm -rf "$PREFIX"
  exit 1
fi
echo "    using $PYTHON"
# The source tree belongs to the login user. Building a package runs code
# from it (setup hooks, the build backend), so the service account gets its
# own copy and does the build. The owner reads; the service account writes.
mkdir "$BUILD/src"; chown "$SERVICE_USER" "$BUILD/src"
# Read as whoever owns the checkout (usually the login user, but an
# administrator may install for someone else from their own copy).
SOURCE_OWNER="$(ls -ld "$SOURCE" | awk '{print $3}')"
id "$SOURCE_OWNER" >/dev/null 2>&1 || { echo "Cannot tell who owns $SOURCE." >&2; exit 1; }
sudo -n -u "$SOURCE_OWNER" /usr/bin/env -i PATH=/usr/bin:/bin tar -C "$SOURCE" \
    --exclude ./.git --exclude ./.venv --exclude ./apps --exclude node_modules -cf - . \
  | as_service tar -C "$BUILD/src" -xf -
mkdir "$PREFIX/venv"; chown "$SERVICE_USER" "$PREFIX/venv"
# --copies: the environment's own python is a file here, not a link back out.
as_service "$PYTHON" -I -m venv --copies "$PREFIX/venv"
# A copy, not an editable install: the running code must not live in a
# directory the login user can write to.
as_service "$PREFIX/venv/bin/python" -I -m pip install --quiet --disable-pip-version-check --no-cache-dir "$BUILD/src"
finish "$PREFIX/venv"
mkdir -p "$PREFIX/bin"
ln -sf "$PREFIX/venv/bin/agent-auth" "$BINARY"
finish "$PREFIX"
[ -x "$BINARY" ] || { echo "Install failed: $BINARY is missing." >&2; exit 1; }
# From here the environment is root-owned, so asking it a question as root is safe.
# shellcheck disable=SC2046
FOUND="$(IFS=$'\n'; writable_by_login "$PREFIX" $(loaded_from "$PYTHON"))"
if [ -n "$FOUND" ]; then
  echo "Refusing to continue: $LOGIN_USER can modify $FOUND, which the broker would run." >&2
  rm -rf "$PREFIX"
  exit 1
fi

echo "==> 3/4 token and config in $CONFIG_DIR"
mkdir -p "$CONFIG_DIR"
chown root "$CONFIG_DIR"; chmod 755 "$CONFIG_DIR"
umask 077
TOKEN_FILE="$SERVICE_HOME/.agent-auth/daemon.token"
if [ ! -s "$TOKEN_FILE" ]; then
  "$PREFIX/venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$TOKEN_FILE"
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
  # broker.json and broker_key.pem are one identity, and relay.json is how the
  # paired phone is reached: without all three the phone would have to be paired again.
  for f in vault.json devices.json broker.json broker_key.pem relay.json policy.toml audit.jsonl sync.json sync_key.pem peers.json; do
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
