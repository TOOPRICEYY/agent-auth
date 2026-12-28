#!/bin/bash
# Install agent-auth so the broker runs as its own operating-system user.
# Read docs/SEPARATE_USER.md first; it explains what this buys and what it does not.
#
#   sudo scripts/install-separate-user.sh                 install for the user who ran sudo
#   sudo scripts/install-separate-user.sh --user alice    install for another login user
#   sudo scripts/install-separate-user.sh --migrate       also copy that user's existing ~/.agent-auth state
#   sudo scripts/install-separate-user.sh --python PATH   use this interpreter (must not be writable by the user)
#   sudo scripts/install-separate-user.sh --lock-python   macOS: make the python.org Python root-only first (asks)
#   sudo scripts/install-separate-user.sh --relay-url URL  your own HTTPS address for the relay, instead of Tailscale's
#   sudo scripts/install-separate-user.sh --no-relay      no relay on this computer (yours runs elsewhere)
#   sudo scripts/install-separate-user.sh --relay-apns-key ~/AuthKey_XXXXXXXXXX.p8 --relay-apns-team TEAMID
#                                          push straight to Apple; the key moves to the relay's account
#   sudo scripts/install-separate-user.sh --updates-from CODE
#                                          only the phone that shows this code may approve updates here. Not needed for
#                                          one paired with "agent-auth pair" (docs/UPDATES.md). --no-updates: none may, also on
#                                          later runs, until --updates
#   sudo scripts/install-separate-user.sh --uninstall     remove the rule, config and code (keeps the vault and the account)
#
# What it does, all of it visible below:
#   1. creates a service account that cannot log in
#   2. installs the code into a root-owned directory
#   3. writes a token for the agent's tools, and the config that points at the broker
#   4. adds ONE sudoers line: the login user may start the daemon as the service account
#   5. runs the relay (the mailbox your phone talks to) at boot, as a third account of its
#      own, on loopback, with HTTPS in front of it through Tailscale
#   6. macOS: runs the broker itself at boot too, so the phone can reach this computer
#      before any agent has started it
set -euo pipefail
# The caller's could leave what is made below open to every account until its rights are set.
umask 022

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
RELAY=1
RELAY_URL=""
RELAY_PORT="8787"
RELAY_HTTPS_PORT="8443"
RELAY_PUSH=""
RELAY_APNS_KEY=""
RELAY_APNS_KEY_ID=""
RELAY_APNS_TEAM=""
RELAY_APNS_TOPIC=""
RELAY_LABEL="com.agentauth.relay"
RELAY_PLIST="/Library/LaunchDaemons/$RELAY_LABEL.plist"
RELAY_LOG="/var/log/agent-auth-relay.log"
RELAY_UNIT="/etc/systemd/system/agent-auth-relay.service"
UPDATES_FROM=""
UPDATES=1
UPDATER_LABEL="com.agentauth.updater"
UPDATER_PLIST="/Library/LaunchDaemons/$UPDATER_LABEL.plist"
UPDATER_UNIT="/etc/systemd/system/agent-auth-updater"
BROKER_LABEL="com.agentauth.broker"
BROKER_PLIST="/Library/LaunchDaemons/$BROKER_LABEL.plist"
SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -s)" in
  Darwin) SERVICE_USER="_agentauth"; SERVICE_HOME="/var/db/agent-auth"
          RELAY_USER="_agentauthrelay"; RELAY_HOME="/var/db/agent-auth-relay"
          BUILD_USER="_agentauthbuild"; UPDATE_HOME="/var/db/agent-auth-update" ;;
  Linux)  SERVICE_USER="agentauth";  SERVICE_HOME="/var/lib/agent-auth"
          RELAY_USER="agentauthrelay"; RELAY_HOME="/var/lib/agent-auth-relay"
          BUILD_USER="agentauthbuild"; UPDATE_HOME="/var/lib/agent-auth-update" ;;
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
    --no-relay) RELAY=0; shift ;;
    --relay-url) RELAY_URL="$2"; shift 2 ;;
    --relay-port) RELAY_PORT="$2"; shift 2 ;;
    --relay-https-port) RELAY_HTTPS_PORT="$2"; shift 2 ;;
    --relay-push) RELAY_PUSH="$2"; shift 2 ;;
    --relay-apns-key) RELAY_APNS_KEY="$2"; shift 2 ;;
    --relay-apns-key-id) RELAY_APNS_KEY_ID="$2"; shift 2 ;;
    --relay-apns-team) RELAY_APNS_TEAM="$2"; shift 2 ;;
    --relay-apns-topic) RELAY_APNS_TOPIC="$2"; shift 2 ;;
    --updates-from) UPDATES_FROM="$2"; shift 2 ;;
    --no-updates) UPDATES=0; shift ;;
    --updates) UPDATES=2; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

[ "$(id -u)" = "0" ] || { echo "Run this with sudo." >&2; exit 1; }
while :; do case "$PREFIX" in ?*/) PREFIX="${PREFIX%/}" ;; *) break ;; esac; done  # what is kept goes beside it, not into it
BINARY="$PREFIX/bin/agent-auth"

start_job() {  # $1 = label, $2 = its definition (macOS); one that is still being stopped refuses, for up to launchd's 20 seconds
  local n
  for n in $(seq 1 14); do
    launchctl bootstrap system "$2" 2>/dev/null && return 0
    if [ "$n" -gt 2 ] && launchctl print "system/$1" >/dev/null 2>&1; then return 0; fi  # it is there already
    sleep 2
  done
  launchctl bootstrap system "$2"
}
stop_relay() {  # stop the relay service and remove its definition, if there is one
  if [ "$(uname -s)" = "Darwin" ]; then
    launchctl bootout "system/$RELAY_LABEL" 2>/dev/null || true
    # bootout returns before the job is gone; a bootstrap in that window fails with EIO.
    for _ in $(seq 1 100); do launchctl print "system/$RELAY_LABEL" >/dev/null 2>&1 || break; sleep 0.25; done
    rm -f "$RELAY_PLIST"
  else
    if [ -d /run/systemd/system ] && [ -f "$RELAY_UNIT" ]; then
      systemctl disable --now agent-auth-relay.service >/dev/null 2>&1 || true
    fi
    rm -f "$RELAY_UNIT"
    [ -d /run/systemd/system ] && systemctl daemon-reload || true
  fi
}

stop_broker() {  # stop the broker: its boot service (macOS) and any broker started by hand
  id "$SERVICE_USER" >/dev/null 2>&1 || return 0
  if [ "$(uname -s)" = "Darwin" ]; then
    launchctl bootout "system/$BROKER_LABEL" 2>/dev/null || true
    for _ in $(seq 1 100); do launchctl print "system/$BROKER_LABEL" >/dev/null 2>&1 || break; sleep 0.25; done
    rm -f "$BROKER_PLIST"
  fi
  # One started through the sudoers rule (by an agent's tools or by hand) holds the port.
  pkill -TERM -U "$SERVICE_USER" -f "$PREFIX/.* serve( --wait)?\$" 2>/dev/null || true
  for _ in $(seq 1 40); do pgrep -U "$SERVICE_USER" -f "$PREFIX/.* serve( --wait)?\$" >/dev/null 2>&1 || break; sleep 0.25; done
}

stop_updater() {  # stop the updater's service; its definition stays, so that a failed install can start it again
  if [ "$(uname -s)" = "Darwin" ]; then
    launchctl bootout "system/$UPDATER_LABEL" 2>/dev/null || true
    for _ in $(seq 1 100); do launchctl print "system/$UPDATER_LABEL" >/dev/null 2>&1 || break; sleep 0.25; done
  elif [ -d /run/systemd/system ] && [ -f "$UPDATER_UNIT.path" ]; then
    systemctl stop agent-auth-updater.path agent-auth-updater.service >/dev/null 2>&1 || true
  fi
}

start_updater() {  # start the updater's service as it is defined, if it is
  if [ "$(uname -s)" = "Darwin" ]; then
    [ -f "$UPDATER_PLIST" ] || return 0
    start_job "$UPDATER_LABEL" "$UPDATER_PLIST"
  elif [ -d /run/systemd/system ] && [ -f "$UPDATER_UNIT.path" ]; then
    # Joined, because "set -e" does not hold in here when the caller looks at the result.
    systemctl daemon-reload \
      && systemctl enable agent-auth-updater.service >/dev/null 2>&1 \
      && systemctl enable --now agent-auth-updater.path >/dev/null 2>&1 \
      && systemctl start --no-block agent-auth-updater.service
  fi
}

remove_updater() {
  stop_updater
  if [ "$(uname -s)" != "Darwin" ] && [ -d /run/systemd/system ] && [ -f "$UPDATER_UNIT.path" ]; then
    systemctl disable agent-auth-updater.path agent-auth-updater.service >/dev/null 2>&1 || true
  fi
  rm -f "$UPDATER_PLIST" "$UPDATER_UNIT.path" "$UPDATER_UNIT.service"
  [ -d /run/systemd/system ] && systemctl daemon-reload || true
}

if [ "$UNINSTALL" = "1" ]; then
  remove_updater
  rm -f "$CONFIG_DIR/update.json"
  rm -rf "$UPDATE_HOME"
  stop_relay
  stop_broker
  rm -f "$SUDOERS" "$CONFIG_DIR/no-updates" "$CONFIG_DIR/client.json" "$CONFIG_DIR/client.token" "$CONFIG_DIR/browser.token" "$CONFIG_DIR/relay.json"
  rmdir "$CONFIG_DIR" 2>/dev/null || true
  rm -rf "$PREFIX" "$PREFIX.previous" "$PREFIX".broken.* "$PREFIX".kept* "$PREFIX.installing"
  rm -f "$RELAY_LOG"
  echo "Removed the sudoers rule, the config and $PREFIX."
  echo "The vault and keys are still in $SERVICE_HOME, owned by $SERVICE_USER. Delete them yourself if you mean to."
  echo "The relay was stopped. Its mailboxes are still in $RELAY_HOME. If Tailscale was serving it:"
  echo "  tailscale serve --https=$RELAY_HTTPS_PORT off"
  if [ "$(uname -s)" = "Darwin" ]; then
    echo "The $SERVICE_USER account was kept, since it owns them. To remove both:"
    echo "  sudo rm -rf $SERVICE_HOME && sudo dscl . -delete /Users/$SERVICE_USER && sudo dscl . -delete /Groups/$SERVICE_USER"
  else
    echo "The $SERVICE_USER account was kept, since it owns them. To remove both: sudo userdel -r $SERVICE_USER"
  fi
  if id "$BUILD_USER" >/dev/null 2>&1; then
    echo "The $BUILD_USER account, which built the code, was kept too. It owns nothing. To remove it:"
    if [ "$(uname -s)" = "Darwin" ]; then
      echo "  sudo dscl . -delete /Users/$BUILD_USER && sudo dscl . -delete /Groups/$BUILD_USER"
    else
      echo "  sudo userdel $BUILD_USER"
    fi
  fi
  exit 0
fi

[ -n "$LOGIN_USER" ] && [ "$LOGIN_USER" != "root" ] || { echo "Say which login user the agent runs as: --user NAME" >&2; exit 1; }
id "$LOGIN_USER" >/dev/null 2>&1 || { echo "No such user: $LOGIN_USER" >&2; exit 1; }
case "$LOGIN_USER$PREFIX$PORT$RELAY_PORT$RELAY_HTTPS_PORT" in *[!A-Za-z0-9_./-]*) echo "Unexpected characters in --user, --prefix or a port." >&2; exit 1 ;; esac
case "$RELAY_PUSH" in *[!a-z,-]*) echo "--relay-push is one of expo, apns, ntfy, none, or several with commas." >&2; exit 1 ;; esac
case "$RELAY_APNS_KEY_ID$RELAY_APNS_TEAM$RELAY_APNS_TOPIC" in *[!A-Za-z0-9.-]*) echo "Unexpected characters in an --relay-apns option." >&2; exit 1 ;; esac
case "$RELAY_URL" in
  "") ;;
  *[!A-Za-z0-9_.:/-]*|http://*) echo "--relay-url must be a plain https:// address (phones refuse http)." >&2; exit 1 ;;
  https://*) ;;
  *) echo "--relay-url must start with https://" >&2; exit 1 ;;
esac
LOGIN_GROUP="$(id -gn "$LOGIN_USER")"
LOGIN_HOME="$(eval echo "~$LOGIN_USER")"

make_account() {  # $1 = name, $2 = home, $3 = description: an account that cannot log in
  id "$1" >/dev/null 2>&1 && return 0
  if [ "$(uname -s)" = "Darwin" ]; then
    # A hidden account with no password and no shell. Ids below 500 do not
    # appear in the login window.
    local next=401
    while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$next" \
       || dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$next"; do
      next=$((next + 1))
    done
    dscl . -create "/Groups/$1"
    dscl . -create "/Groups/$1" PrimaryGroupID "$next"
    dscl . -create "/Users/$1"
    dscl . -create "/Users/$1" UniqueID "$next"
    dscl . -create "/Users/$1" PrimaryGroupID "$next"
    dscl . -create "/Users/$1" UserShell /usr/bin/false
    dscl . -create "/Users/$1" NFSHomeDirectory "$2"
    dscl . -create "/Users/$1" RealName "$3"
    dscl . -create "/Users/$1" IsHidden 1
    dscl . -create "/Users/$1" Password '*'
  else
    useradd --system --user-group --home-dir "$2" --shell /usr/sbin/nologin "$1"
  fi
}

echo "==> 1/5 service account $SERVICE_USER"
make_account "$SERVICE_USER" "$SERVICE_HOME" "agent-auth broker"
SERVICE_GROUP="$(id -gn "$SERVICE_USER")"
# A rule for everything below: root never creates, writes, reads or changes
# the owner of anything INSIDE a service account's directory. That account
# can put a link there pointing at any file on the machine, and root would
# follow it: a chown hands the target over, a write overwrites it, a read
# copies it out. So root makes the directory itself (its parent is root's,
# so it cannot be swapped) and everything inside is done as the account.
as_owner() {  # $1 = account; run the rest as that account, clean environment, in /
  local who="$1"; shift
  (cd / && sudo -n -H -u "$who" /usr/bin/env -i PATH=/usr/bin:/bin "$@")
}
# For the new version's own Python: it may be a hostile build's. So it does not
# get this terminal, where it could type commands for the shell this returns
# to, and what it says there is cleaned first. Needs $PYTHON, so step 2 or later.
APART='import subprocess, sys
r = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True)
sys.stdout.buffer.write(r.stdout)
for line in r.stderr.decode("utf-8", "replace").splitlines()[-20:]:
    print("".join(c if c.isprintable() else "?" for c in line)[:500], file=sys.stderr)
sys.exit(1 if r.returncode else 0)'
as_owner_apart() {  # $1 = account; like as_owner, without the terminal or any input
  local who="$1"; shift
  (cd / && "$PYTHON" -I -c "$APART" sudo -n -H -u "$who" /usr/bin/env -i PATH=/usr/bin:/bin "$@")
}
own_dir() {  # $1 = account, $2 = its directory, whose parent only root can write
  [ -L "$2" ] && { echo "Refusing: $2 is a link." >&2; exit 1; }
  [ -d "$2" ] || mkdir "$2"
  chown -h "$1:$(id -gn "$1")" "$2"
  chmod 700 "$2"
}
new_token() {  # $1 = account, $2 = file: keep the token that is there, or make one, as the account
  as_owner "$1" /bin/sh -c 'umask 077
    [ -s "$1" ] || /usr/bin/od -An -N32 -tx1 /dev/urandom | /usr/bin/tr -d " \n" > "$1"
    chmod 600 "$1"' sh "$2"
}
own_dir "$SERVICE_USER" "$SERVICE_HOME"
as_owner "$SERVICE_USER" /bin/sh -c 'mkdir -p "$1" && chmod 700 "$1"' sh "$SERVICE_HOME/.agent-auth"

# Nothing of the build account runs, and nothing it left starts something later.
stop_builder() {
  local n job uid
  uid="$(id -u "$BUILD_USER" 2>/dev/null)" || return 0
  for n in $(seq 1 50); do
    pkill -KILL -U "$BUILD_USER" 2>/dev/null || true
    if ! pgrep -U "$BUILD_USER" >/dev/null 2>&1; then
      crontab -u "$BUILD_USER" -r </dev/null >/dev/null 2>&1 || true
      for job in /private/var/at/jobs /var/spool/cron/atjobs /var/spool/at /var/spool/atjobs; do
        [ ! -d "$job" ] || find "$job" -maxdepth 1 -type f -user "$uid" -exec rm -f {} + 2>/dev/null || true
      done
      if [ "$(uname -s)" = "Darwin" ]; then
        launchctl bootout "user/$uid" 2>/dev/null || true
      elif [ -d /run/systemd/system ]; then
        loginctl disable-linger "$BUILD_USER" 2>/dev/null || true
        loginctl terminate-user "$BUILD_USER" 2>/dev/null || true
      fi
      pgrep -U "$BUILD_USER" >/dev/null 2>&1 || return 0
    fi
    sleep 0.1
  done
  echo "A program of $BUILD_USER would not stop." >&2; exit 1
}

# An upgrade can fail half way (no network, no disk space). What was here is
# set aside, not deleted, and comes back unless the new code is complete and
# its relay and broker answer, where the old ones did: without them no agent
# can sign in and no phone can approve until it is mended.
PREVIOUS="$PREFIX.previous"
NEW_CODE=0
SETTLED=0
# What this script writes outside $PREFIX before that is known. The vault, the
# phones and the relay's mailboxes are not here: no step of this script changes them.
# The folder is there, beside $PREVIOUS, for exactly as long as the old version
# may have to come back: also after a power cut, when this is run again. With it
# and no $PREVIOUS, the code in $PREFIX is still the old one, or back already.
KEPT="$PREFIX.kept"
KEPT_FILES="$SUDOERS $BROKER_PLIST $RELAY_PLIST $RELAY_UNIT $CONFIG_DIR/client.json $CONFIG_DIR/client.token \
  $CONFIG_DIR/browser.token $CONFIG_DIR/relay.json $CONFIG_DIR/relay-apns"
PUT_BACK=1  # 0: a file of the old version could not be put back, so the copies stay
unlock_tokens() {  # the two files here that are the login user's, who on a Mac can mark them "cannot be changed", for root too
  local f
  [ "$(uname -s)" = "Darwin" ] || return 0
  for f in "$CONFIG_DIR/client.token" "$CONFIG_DIR/browser.token"; do
    if [ -f "$f" ] && [ ! -L "$f" ]; then /usr/bin/chflags 0 "$f"; fi
  done
}
answers() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
answers_soon() {  # it may have been started just now, by the way back of a run before this one, say
  local n
  for n in $(seq 1 30); do answers "$1" && return 0; sleep 1; done
  return 1
}
go_back() {  # the new version is in place but does not work: the one before, as it was
  rm -f "$SUDOERS" || true  # or an agent could start the new one again meanwhile
  stop_relay || true
  stop_broker || true
  rm -rf "$PREFIX" || mv "$PREFIX" "$PREFIX.broken.$$" || true
  if [ -e "$PREFIX" ] || ! mv "$PREVIOUS" "$PREFIX"; then
    echo "$PREFIX could not be cleared. The version that was here before is in $PREVIOUS." >&2 || true
    return 1
  fi
  put_back_files || return 1
  echo "The new version was taken out again. The one that was here before is back in place." >&2 || true
}
put_back_files() {  # what belongs to the old version outside $PREFIX, and its services
  local f
  PUT_BACK=1
  unlock_tokens || true
  for f in $KEPT_FILES; do
    if [ -f "$KEPT$f" ]; then
      # One that fails must not keep the others, and the services, from coming back.
      cp -p "$KEPT$f" "$f" || { PUT_BACK=0; echo "$f could not be put back; the copy is in $KEPT." >&2 || true; }
    elif [ ! -L "$f" ]; then
      rm -f "$f" || true
    fi
  done
  if [ "$(uname -s)" = "Darwin" ]; then
    [ ! -f "$RELAY_PLIST" ] || start_job "$RELAY_LABEL" "$RELAY_PLIST" || { echo "The relay could not be started." >&2 || true; }
    [ ! -f "$BROKER_PLIST" ] || start_job "$BROKER_LABEL" "$BROKER_PLIST" || { echo "The broker could not be started." >&2 || true; }
  elif [ -d /run/systemd/system ] && [ -f "$RELAY_UNIT" ]; then
    systemctl daemon-reload || true
    systemctl enable agent-auth-relay.service >/dev/null 2>&1 || true
    systemctl restart agent-auth-relay.service || { echo "The relay could not be started." >&2 || true; }
  fi
  BOOT_BEFORE=""  # done here
  [ "$PUT_BACK" = "1" ]
}
all_back() {
  local f
  [ "$PUT_BACK" = "1" ] || return 1
  for f in $KEPT_FILES; do [ ! -f "$KEPT$f" ] || cmp -s "$KEPT$f" "$f" || return 1; done
}
let_go() {  # nothing has to come back any more; in one step, so that half a folder is never taken for a whole one
  sync  # whatever is in use now, all of it on the disk first
  [ ! -d "$KEPT" ] || mv "$KEPT" "$KEPT.gone" || true
  rm -rf "$KEPT.gone" || true
}
BUILD=""
BOOT_BEFORE=""
# Whoever can write to a folder $PREFIX is in could swap what is kept there.
mkdir -p "$(dirname "$PREFIX")"
for above in "$(dirname "$PREFIX")" "$(cd "$(dirname "$PREFIX")" && pwd -P)"; do
  while :; do
    if [ ! -O "$above" ] || as_owner "$LOGIN_USER" /bin/test -w "$above"; then
      echo "Refusing to continue: $LOGIN_USER can modify $above, or it is not root's, and the broker would run what is in it." >&2
      exit 1
    fi
    case "$above" in /|.) break ;; esac
    above="$(dirname "$above")"
  done
done
# One at a time: closing the terminal leaves the way back at work for a while.
LOCK="$PREFIX.installing"
if ! (set -C; echo $$ > "$LOCK") 2>/dev/null; then
  if ps -ww -o args= -p "$(cat "$LOCK")" 2>/dev/null | grep -q install-separate-user; then
    echo "Another run of this installer is still at work. Try again when it has ended." >&2
    exit 1
  fi
  echo $$ > "$LOCK"
fi
rm -rf "$KEPT.new" "$KEPT.gone"
if [ -d "$KEPT" ]; then
  trap '' INT TERM HUP  # it takes a moment, and stopped half way it leaves the services off
  echo "    The last install was cut off before its new version was known to work."
  stop_updater
  if [ -d "$PREVIOUS" ]; then go_back; else put_back_files; fi || { start_updater || true; exit 1; }
  for f in $(seq 1 60); do  # so that it counts below as one that worked
    if { [ ! -f "$RELAY_PLIST" ] && [ ! -f "$RELAY_UNIT" ]; } || answers "$RELAY_PORT"; then
      if [ ! -f "$BROKER_PLIST" ] || answers "$PORT"; then break; fi
    fi
    [ "$(uname -s)" = "Darwin" ] || [ -d /run/systemd/system ] || break  # nothing here starts them
    sleep 1
  done
fi
let_go
if [ -d "$PREVIOUS" ]; then  # left by a run that was cut off (a power cut, say)
  if [ -x "$BINARY" ]; then rm -rf "$PREVIOUS"; else rm -rf "$PREFIX"; mv "$PREVIOUS" "$PREFIX"; fi
fi
tidy_up() {
  local result=$?
  # A second Ctrl-C, or the terminal closing, must not stop this half way.
  trap '' INT TERM HUP PIPE
  trap - EXIT
  # Nothing in here may stop it: what follows brings the previous version back.
  # A build that was cut off may still be writing (hence stopping it first).
  if [ -n "$BUILD" ]; then
    ( stop_builder ) 2>/dev/null || true
    rm -rf "$BUILD" || true
  fi
  if [ "$NEW_CODE" = "1" ] && [ "$SETTLED" = "0" ] && [ -d "$PREVIOUS" ]; then
    go_back || true
  fi
  if [ "$SETTLED" = "1" ]; then let_go; rm -rf "$PREVIOUS" || true; fi
  if [ "$NEW_CODE" = "0" ] && [ -d "$PREVIOUS" ]; then
    rm -rf "$PREFIX" || mv "$PREFIX" "$PREFIX.broken.$$" || true
    if [ ! -e "$PREFIX" ] && mv "$PREVIOUS" "$PREFIX"; then
      echo "The new version was not installed. The one that was here before is back in place." >&2 || true
    else
      echo "The new version was not installed, and $PREFIX could not be cleared. The one that was here before is in $PREVIOUS." >&2 || true
    fi
  fi
  if [ "$result" != "0" ] && [ -n "$BOOT_BEFORE" ] && [ -x "$BINARY" ]; then
    stop_broker || true  # all the way: this may have been cut off in the middle of it
    printf '%s\n' "$BOOT_BEFORE" > "$BROKER_PLIST"
    chown root:wheel "$BROKER_PLIST"; chmod 644 "$BROKER_PLIST"
    start_job "$BROKER_LABEL" "$BROKER_PLIST" || true
  fi
  # Without it no update could be approved from the phone, only made here.
  [ "$result" = "0" ] || { stop_updater || true; start_updater || true; }  # stopped all the way first, as above
  # Last, and only if all of it is back.
  if [ ! -d "$PREVIOUS" ] && { [ ! -d "$KEPT" ] || all_back; }; then let_go; fi
  rm -f "$LOCK" || true
  exit "$result"
}
trap tidy_up EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

unlock_tokens
mkdir -m 700 "$KEPT.new"
[ "$(uname -s)" != "Darwin" ] || /bin/chmod -N "$KEPT.new"  # a list inherited from above would count beside the 700
for f in $KEPT_FILES; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then mkdir -p "$KEPT.new$(dirname "$f")"; cp -p "$f" "$KEPT.new$f"; fi
done
sync
mv "$KEPT.new" "$KEPT"
# Only what worked before can show that the new version is what broke it.
RELAY_ANSWERED=0; BROKER_ANSWERED=0
if [ -f "$RELAY_PLIST" ] || [ -f "$RELAY_UNIT" ]; then if answers_soon "$RELAY_PORT"; then RELAY_ANSWERED=1; fi; fi
if [ -f "$BROKER_PLIST" ] && answers_soon "$PORT"; then BROKER_ANSWERED=1; fi

# An update approved on the phone must not replace the code while this does.
stop_updater
# A running broker would keep the old code, and launchd would restart it from a half-copied tree.
if [ "$(uname -s)" = "Darwin" ] && [ -f "$BROKER_PLIST" ]; then BOOT_BEFORE="$(cat "$BROKER_PLIST")"; fi
stop_broker
echo "==> 2/5 code in $PREFIX (owned by root)"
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
# all programs that came from somewhere. They run as the build account, which
# owns nothing. A program is not run at all, by anyone, while the login user could have
# replaced it.
cd /  # python puts the current directory on its import path; never the caller's
writable_by_login() {  # prints the first path under "$@" that $LOGIN_USER could change
  sudo -n -u "$LOGIN_USER" /usr/bin/env -i "$CHECK_PYTHON" -I - "$@" <<'PY'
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
# private per-user folder), which the build account cannot enter even to
# reach a directory it owns inside it.
BUILD="$(mktemp -d "$( [ -d /private/tmp ] && echo /private/tmp || echo /tmp )/agent-auth-build.XXXXXX")"
chmod 711 "$BUILD"
# What came from somewhere runs as an account of its own, which owns nothing.
# Not as the broker's: that one may have been taken over, and a program it left
# running could then change what is being built, and what root runs after it.
# What an earlier build may have left in this one is ended first.
make_account "$BUILD_USER" /var/empty "agent-auth builds"
stop_builder
mkdir "$BUILD/home" "$BUILD/staged" "$BUILD/own"
chown "$BUILD_USER" "$BUILD/home"; chmod 700 "$BUILD/home" "$BUILD/staged"
PASS=""  # how to reach the package index, and nothing else, from the caller's environment
for var in HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE PIP_CERT; do
  if [ -n "${!var:-}" ]; then
    case "${!var}" in *[[:space:]]*) ;; *) PASS="$PASS $var=${!var}" ;; esac
  fi
done
as_builder() {  # run "$@" as the build account, with a clean environment, in an empty directory
  # shellcheck disable=SC2086
  (cd "$BUILD/home" && sudo -n -H -u "$BUILD_USER" /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin \
    HOME="$BUILD/home" TMPDIR="$BUILD/home" $PASS "$@")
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
  as_builder "$1" -I -c "$PROBE"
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
  # reach, and then only as the build account.
  WHY="$LOGIN_USER can replace the program file or a directory above it"
  out_of_reach "$1" || return 1
  local real; real="$(resolve "$1")"
  WHY="older than 3.11, or it does not start"
  as_builder "$real" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null || return 1
  local roots found
  roots="$(loaded_from "$real")" || return 1
  # shellcheck disable=SC2086
  found="$(IFS=$'\n'; writable_by_login $roots)"
  WHY="$LOGIN_USER can modify $found"
  [ -z "$found" ]
}
finish() {  # hand what the build account made to root, with nothing special left on it
  if [ "$(uname -s)" = "Darwin" ]; then
    # Marks such as "cannot be changed" (uchg), and access control lists: a
    # second set of permissions that chown and chmod 755 leave in place, so
    # the account that built it could still write.
    find "$1" -exec /usr/bin/chflags -h 0 {} +  # one by one: chflags and chmod take -h or -R, not both
    chown -hR root "$1"
    find "$1" -exec /bin/chmod -h -N {} +
  fi
  chown -hR root "$1"
  chmod -R a-s,go-w "$1"
}

if [ -x "$BINARY" ]; then mv "$PREFIX" "$PREVIOUS"; else rm -rf "$PREFIX"; fi
# Until everything in it is finished only root and the build account get in:
# rights that new files inherit from the folder above (an access control list
# on /opt, say) could otherwise let anyone change them meanwhile.
# The list goes first, so that nothing made in here gets it, by updates neither.
mkdir -m 700 "$PREFIX"
if [ "$(uname -s)" = "Darwin" ]; then
  /bin/chmod -N "$PREFIX"
elif command -v setfacl >/dev/null; then
  setfacl -b -k "$PREFIX" 2>/dev/null || true  # fails where the disk has no such lists
elif out_of_reach /usr/bin/python3; then
  /usr/bin/python3 -I -c 'import os, sys
for name in ("system.posix_acl_default", "system.posix_acl_access"):
    try: os.removexattr(sys.argv[1], name)
    except OSError: pass  # no such list
' "$PREFIX" || true
fi
case "$(ls -ld "$PREFIX" | awk '{print $1}')" in
  *+) if [ "$(uname -s)" != "Darwin" ]; then
        echo "$PREFIX inherits an access control list from the folder above it, and nothing here can take it off." >&2
        echo "Install the acl package (setfacl) and run this again." >&2
        rmdir "$PREFIX"; exit 1
      fi ;;
esac
chown "root:$(id -gn "$BUILD_USER")" "$PREFIX"; chmod 710 "$PREFIX"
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
    # prefix. uv runs as the build account, then root takes ownership.
    echo "    no root-owned Python 3.11+ found; installing one into $PREFIX/python with uv"
    mkdir "$PREFIX/python"; chown "$BUILD_USER" "$PREFIX/python"
    as_builder "$(resolve "$UV")" python install 3.13 --install-dir "$PREFIX/python" --cache-dir "$BUILD/home/uv-cache" >/dev/null
    stop_builder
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
# Read as whoever owns the checkout (usually the login user, but an
# administrator may install for someone else from their own copy).
SOURCE_OWNER="$(ls -ld "$SOURCE" | awk '{print $3}')"
id "$SOURCE_OWNER" >/dev/null 2>&1 || { echo "Cannot tell who owns $SOURCE." >&2; exit 1; }
# Which version this is, when that can be said: a checkout with nothing changed in it.
VERSION_COMMIT=""
if as_owner "$SOURCE_OWNER" /usr/bin/git -C "$SOURCE" rev-parse HEAD >/dev/null 2>&1 \
    && [ -z "$(as_owner "$SOURCE_OWNER" /usr/bin/git -C "$SOURCE" status --porcelain 2>/dev/null | head -1)" ]; then
  VERSION_COMMIT="$(as_owner "$SOURCE_OWNER" /usr/bin/git -C "$SOURCE" rev-parse HEAD)"
  case "$VERSION_COMMIT" in *[!0-9a-f]*) VERSION_COMMIT="" ;; esac
fi
VERSION_NAME="${VERSION_COMMIT:0:12}"
[ -n "$VERSION_NAME" ] || VERSION_NAME="local-$(date +%Y%m%d%H%M%S)"
# The updater runs as root, now and later. Like this script it comes straight
# from the checkout, and never through a folder of an account that is not to
# be root.
mkdir -p "$PREFIX/updater"
as_owner "$SOURCE_OWNER" /bin/cat "$SOURCE/scripts/updater.py" > "$PREFIX/updater/updater.py"
# So does what this script asks about the relay further down: two files that
# need nothing but Python. The environment built below is never run as root.
# Root owns it, but what is in it came from the build, start-up files included.
mkdir "$BUILD/own/agent_auth"
: > "$BUILD/own/agent_auth/__init__.py"
for part in separate relay_service; do
  as_owner "$SOURCE_OWNER" /bin/cat "$SOURCE/src/agent_auth/$part.py" > "$BUILD/own/agent_auth/$part.py"
done
chmod -R a+rX "$BUILD/own"
# Each version in a folder of its own, and $PREFIX/venv a link to the one that
# runs. The updater builds this one exactly as it builds an update approved on
# the phone: as the build account, dependencies first and from the lock file
# with their hashes, a copy and not an editable install; root then writes the
# finished files out anew. It prints what the phone is told about changes.
mkdir -p "$PREFIX/versions"
echo "    fetching the pinned dependencies and building (a minute or a few, depending on the network)"
# shellcheck disable=SC2086
PARTS="$(as_owner "$SOURCE_OWNER" tar -C "$SOURCE" \
    --exclude ./.git --exclude ./.venv --exclude ./apps --exclude node_modules -czf - . \
  | /usr/bin/env -i PATH="$PATH" $PASS "$PYTHON" -I "$PREFIX/updater/updater.py" build "$PREFIX" "$VERSION_NAME" "$PYTHON" "$BUILD_USER" "$BUILD")"
ln -s "versions/$VERSION_NAME/venv" "$PREFIX/venv"
# The Chrome extension's files, where Chrome can go on loading them from.
/usr/bin/env -i PATH="$PATH" "$PYTHON" -I "$PREFIX/updater/updater.py" place-extension "$PREFIX" "$VERSION_NAME"
mkdir -p "$PREFIX/bin"
ln -sf "$PREFIX/venv/bin/agent-auth" "$BINARY"
finish "$PREFIX"
chown "root:$(id -g root)" "$PREFIX"; chmod 755 "$PREFIX"
[ -x "$BINARY" ] || { echo "Install failed: $BINARY is missing." >&2; exit 1; }
# shellcheck disable=SC2046
FOUND="$(IFS=$'\n'; writable_by_login "$PREFIX" $(loaded_from "$PYTHON"))"
if [ -n "$FOUND" ]; then
  echo "Refusing to continue: $LOGIN_USER can modify $FOUND, which the broker would run." >&2
  rm -rf "$PREFIX"
  exit 1
fi

NEW_CODE=1

echo "==> 3/5 token and config in $CONFIG_DIR"
mkdir -p "$CONFIG_DIR"
chown root "$CONFIG_DIR"; chmod 755 "$CONFIG_DIR"
umask 077
TOKEN_FILE="$SERVICE_HOME/.agent-auth/daemon.token"
new_token "$SERVICE_USER" "$TOKEN_FILE"
# The agent's copy. It opens the agent-level API only; administration needs a
# second token that stays in the service account's directory.
# Read as the service account, not as root: were the token a link to some
# other file, root would copy that file to where the login user can read it.
unlock_tokens
as_owner "$SERVICE_USER" /usr/bin/head -c 256 "$TOKEN_FILE" > "$CONFIG_DIR/client.token"
[ -s "$CONFIG_DIR/client.token" ] || { echo "Could not read the daemon token." >&2; exit 1; }
chown "$LOGIN_USER:$LOGIN_GROUP" "$CONFIG_DIR/client.token"; chmod 600 "$CONFIG_DIR/client.token"
# The Chrome extension's own token (agent_auth.browser_token): the calls that
# collect what a phone approved take this one, not the agent's. Its copy is
# for the user who runs Chrome. Today that is the same user as the agent, so
# this separates nothing yet; it is what lets the agent be moved to an
# account of its own later without the extension's calls going with it.
BROWSER_TOKEN_FILE="$SERVICE_HOME/.agent-auth/browser.token"
new_token "$SERVICE_USER" "$BROWSER_TOKEN_FILE"
as_owner "$SERVICE_USER" /usr/bin/head -c 256 "$BROWSER_TOKEN_FILE" > "$CONFIG_DIR/browser.token"
[ -s "$CONFIG_DIR/browser.token" ] || { echo "Could not read the extension's token." >&2; exit 1; }
chown "$LOGIN_USER:$LOGIN_GROUP" "$CONFIG_DIR/browser.token"; chmod 600 "$CONFIG_DIR/browser.token"
umask 022
printf '{"service_user": "%s", "binary": "%s", "port": %s}\n' "$SERVICE_USER" "$BINARY" "$PORT" > "$CONFIG_DIR/client.json"
chown root "$CONFIG_DIR/client.json"; chmod 644 "$CONFIG_DIR/client.json"

echo "==> 4/5 sudoers rule (start the daemon, nothing else)"
TMP="$(mktemp)"
cat > "$TMP" <<RULE
# agent-auth: $LOGIN_USER may start the broker as $SERVICE_USER, with a clean
# environment, and may run nothing else as that user without a password.
# always_set_home: HOME is the broker account's own even when sudo is run
# without -H. secure_path: programs it starts are found in system folders
# only, never on a PATH the caller chose.
Defaults!$BINARY env_reset, !setenv, always_set_home, secure_path="/usr/bin:/bin:/usr/sbin:/sbin"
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

# The new version's own Python: for its accounts, never for root (see step 2).
VENV_PYTHON="$PREFIX/venv/bin/python"
# The relay's questions, answered by the checkout's own file and the verified Python.
ASK_RELAY="import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_auth.relay_service import _main; sys.exit(_main(sys.argv[1:]))"
relay_tool() { /usr/bin/env -i "$PYTHON" -I -c "$ASK_RELAY" "$BUILD/own" "$@"; }
RELAY_NOTE=""
PUSH_NOTE=""
if [ "$RELAY" = "1" ]; then
  echo "==> 5/5 relay service, as $RELAY_USER"
  # The relay is the one piece that answers the network, so it gets an
  # account of its own: breaking into it reaches no vault, key or policy.
  make_account "$RELAY_USER" "$RELAY_HOME" "agent-auth relay"
  RELAY_GROUP="$(id -gn "$RELAY_USER")"
  own_dir "$RELAY_USER" "$RELAY_HOME"
  # Creating a mailbox takes this token. Two copies, one per account that
  # needs it, each readable by its owner only. The login user gets none.
  # Each copy is written by the account that keeps it; see the rule above.
  new_token "$RELAY_USER" "$RELAY_HOME/admin.token"
  as_owner "$RELAY_USER" /usr/bin/head -c 256 "$RELAY_HOME/admin.token" \
    | as_owner "$SERVICE_USER" /bin/sh -c 'umask 077; cat > "$1"; chmod 600 "$1"' sh "$SERVICE_HOME/.agent-auth/relay-admin.token"
  # Push straight to Apple. The key is read as the login user (so this
  # script can copy nothing that user could not read themselves), written as
  # the relay's account into its own directory, readable by it alone, and
  # checked there by that account. Who it speaks for is kept in $CONFIG_DIR,
  # so running this again without the options keeps it.
  APNS_SAVED="$CONFIG_DIR/relay-apns"
  if [ -n "$RELAY_APNS_KEY" ]; then
    case "$RELAY_APNS_KEY" in /*) ;; *) RELAY_APNS_KEY="$PWD/$RELAY_APNS_KEY" ;; esac
    if [ -z "$RELAY_APNS_KEY_ID" ]; then
      case "$(basename "$RELAY_APNS_KEY")" in
        AuthKey_??????????.p8) RELAY_APNS_KEY_ID="$(basename "$RELAY_APNS_KEY" .p8)"; RELAY_APNS_KEY_ID="${RELAY_APNS_KEY_ID#AuthKey_}" ;;
        *) echo "Name the key's id with --relay-apns-key-id (Apple names the file AuthKey_<KEY ID>.p8)." >&2; exit 1 ;;
      esac
    fi
    case "$RELAY_APNS_KEY_ID" in *[!A-Z0-9]*|"") echo "An APNs key id is ten capital letters and digits." >&2; exit 1 ;; esac
    [ -n "$RELAY_APNS_TEAM" ] || { echo "Pass your Apple team id with --relay-apns-team." >&2; exit 1; }
    APNS_DEST="$RELAY_HOME/AuthKey_$RELAY_APNS_KEY_ID.p8"
    if [ "$RELAY_APNS_KEY" = "$APNS_DEST" ]; then
      echo "    The APNs key is already the relay's; push settings kept."
    elif ! as_owner "$LOGIN_USER" /bin/test -r "$RELAY_APNS_KEY"; then
      echo "$LOGIN_USER cannot read $RELAY_APNS_KEY. Point --relay-apns-key at the .p8 you downloaded, or leave it off to keep the key already installed." >&2
      exit 1
    else
      # Written beside the installed key and checked there; it replaces the
      # installed key only once it loads, so a mistyped team keeps the old one.
      as_owner "$LOGIN_USER" /bin/cat -- "$RELAY_APNS_KEY" \
        | as_owner "$RELAY_USER" /bin/sh -c 'umask 077; rm -f "$1"; cat > "$1"; chmod 600 "$1"' sh "$APNS_DEST.new"
    fi
    APNS_CHECK="$APNS_DEST"; [ "$RELAY_APNS_KEY" = "$APNS_DEST" ] || APNS_CHECK="$APNS_DEST.new"
    if ! as_owner_apart "$RELAY_USER" "$VENV_PYTHON" -I -m agent_auth.relay_service check-apns \
        --key "$APNS_CHECK" --team "$RELAY_APNS_TEAM" --key-id "$RELAY_APNS_KEY_ID" >/dev/null; then
      [ "$APNS_CHECK" = "$APNS_DEST" ] || as_owner "$RELAY_USER" /bin/rm -f "$APNS_CHECK"
      echo "That APNs key did not load; nothing was changed for push." >&2; exit 1
    fi
    [ "$APNS_CHECK" = "$APNS_DEST" ] || as_owner "$RELAY_USER" /bin/mv -f -- "$APNS_CHECK" "$APNS_DEST"
    umask 022
    printf '%s %s %s\n' "$RELAY_APNS_KEY_ID" "$RELAY_APNS_TEAM" "${RELAY_APNS_TOPIC:-com.gabrielprice.agentauth}" > "$APNS_SAVED"
    chown root "$APNS_SAVED"; chmod 644 "$APNS_SAVED"
    [ "$RELAY_APNS_KEY" = "$APNS_DEST" ] || echo "    APNs key $RELAY_APNS_KEY_ID now belongs to $RELAY_USER. You may delete $RELAY_APNS_KEY."
  elif [ -f "$APNS_SAVED" ] && [ ! -L "$APNS_SAVED" ]; then
    read -r RELAY_APNS_KEY_ID SAVED_TEAM SAVED_TOPIC < "$APNS_SAVED" || true
    RELAY_APNS_TEAM="${RELAY_APNS_TEAM:-$SAVED_TEAM}"; RELAY_APNS_TOPIC="${RELAY_APNS_TOPIC:-$SAVED_TOPIC}"
    case "$RELAY_APNS_KEY_ID$RELAY_APNS_TEAM$RELAY_APNS_TOPIC" in *[!A-Za-z0-9.-]*) RELAY_APNS_KEY_ID="" ;; esac
    if [ -n "$RELAY_APNS_KEY_ID" ]; then
      # Loaded, not assumed: a relay whose key is missing or empty starts all
      # the same and rings no phone.
      if as_owner_apart "$RELAY_USER" "$VENV_PYTHON" -I -m agent_auth.relay_service check-apns \
          --key "$RELAY_HOME/AuthKey_$RELAY_APNS_KEY_ID.p8" --team "$RELAY_APNS_TEAM" --key-id "$RELAY_APNS_KEY_ID" >/dev/null; then
        echo "    Push through Apple: settings kept (key $RELAY_APNS_KEY_ID, checked)."
      else
        PUSH_NOTE="The APNs key installed earlier ($RELAY_APNS_KEY_ID) is missing or does not load, so no phone will ring.
Run this again with --relay-apns-key and the AuthKey_$RELAY_APNS_KEY_ID.p8 you downloaded from Apple."
      fi
      # A new --relay-apns-team or --relay-apns-topic on its own is remembered too.
      umask 022
      printf '%s %s %s\n' "$RELAY_APNS_KEY_ID" "$RELAY_APNS_TEAM" "$RELAY_APNS_TOPIC" > "$APNS_SAVED"
    fi
  fi
  [ -n "$RELAY_PUSH" ] || { [ -n "$RELAY_APNS_KEY_ID" ] && RELAY_PUSH="apns"; } || RELAY_PUSH="expo"
  case ",$RELAY_PUSH," in
    *,apns,*) [ -n "$RELAY_APNS_KEY_ID" ] || { echo "--relay-push apns needs --relay-apns-key and --relay-apns-team." >&2; exit 1; } ;;
    *) RELAY_APNS_KEY_ID="" ;;
  esac
  relay_unit() {  # $1 = launchd | systemd: print the service definition
    relay_tool unit --kind "$1" \
      --program "$PREFIX/venv/bin/agent-auth-relay" --user "$RELAY_USER" --home "$RELAY_HOME" \
      --port "$RELAY_PORT" --push "$RELAY_PUSH" --apns-key-id "$RELAY_APNS_KEY_ID" \
      --apns-team "$RELAY_APNS_TEAM" --apns-topic "${RELAY_APNS_TOPIC:-com.gabrielprice.agentauth}"
  }
  STARTED=1
  stop_relay
  if [ "$(uname -s)" = "Darwin" ]; then
    # Its log is beside the system's, in a folder of root's: launchd may open it
    # as root, and in the relay's own folder it could be a link to anything.
    [ -e "$RELAY_LOG" ] || : > "$RELAY_LOG"
    chown "$RELAY_USER" "$RELAY_LOG"; chmod 600 "$RELAY_LOG"
    relay_unit launchd > "$RELAY_PLIST"
    chown root:wheel "$RELAY_PLIST"; chmod 644 "$RELAY_PLIST"
    start_job "$RELAY_LABEL" "$RELAY_PLIST"
  else
    relay_unit systemd > "$RELAY_UNIT"
    chown root "$RELAY_UNIT"; chmod 644 "$RELAY_UNIT"
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload
      systemctl enable agent-auth-relay.service >/dev/null 2>&1
      systemctl restart agent-auth-relay.service
    else
      STARTED=0
      RELAY_NOTE="This machine does not run systemd, so the relay was not started. Its definition is in $RELAY_UNIT."
    fi
  fi
  if [ "$STARTED" = "1" ] && ! relay_tool wait --port "$RELAY_PORT"; then
    if [ "$RELAY_ANSWERED" = "1" ] && [ -d "$PREVIOUS" ]; then
      echo "The new version's relay does not answer on 127.0.0.1:$RELAY_PORT, and the one before did." >&2
      exit 1
    fi
    RELAY_NOTE="The relay was installed but does not answer on 127.0.0.1:$RELAY_PORT. Look in $RELAY_LOG (macOS) or: journalctl -u agent-auth-relay"
  fi
  # HTTPS in front, inside the tailnet only. Tailscale's own program does
  # this. It is run as root only if the login user could not have replaced
  # it; otherwise as the login user, who on a Mac is the one Tailscale
  # listens to anyway.
  if [ -z "$RELAY_URL" ]; then
    TAILSCALE="$(relay_tool tailscale-path)"
    if [ -z "$TAILSCALE" ]; then
      RELAY_NOTE="${RELAY_NOTE:+$RELAY_NOTE
}Tailscale is not installed, so the relay has no HTTPS address and a phone cannot reach it yet.
Install Tailscale here and on the phone, then run this installer again (or pass --relay-url)."
    else
      FRONT_ERR="$(mktemp)"
      if out_of_reach "$TAILSCALE"; then
        RELAY_URL="$(relay_tool front --port "$RELAY_PORT" --https-port "$RELAY_HTTPS_PORT" 2>"$FRONT_ERR")" || RELAY_URL=""
      else
        RELAY_URL="$(cd / && sudo -n -H -u "$LOGIN_USER" /usr/bin/env -i HOME="$LOGIN_HOME" "$PYTHON" -I -c "$ASK_RELAY" "$BUILD/own" front --port "$RELAY_PORT" --https-port "$RELAY_HTTPS_PORT" 2>"$FRONT_ERR")" || RELAY_URL=""
      fi
      case "$RELAY_URL" in
        https://*) case "$RELAY_URL" in *[!A-Za-z0-9_.:/-]*) RELAY_URL="" ;; esac ;;
        *) RELAY_URL="" ;;
      esac
      if [ -z "$RELAY_URL" ]; then
        RELAY_NOTE="${RELAY_NOTE:+$RELAY_NOTE
}The relay has no HTTPS address yet: $(tr -d '\000-\037' < "$FRONT_ERR" | cut -c1-600)
Fix that, then run this installer again."
      fi
      rm -f "$FRONT_ERR"
    fi
  fi
  # Public facts only (the token is elsewhere). Root-owned: it decides which
  # relay `agent-auth pair` trusts with a new pairing.
  printf '{"port": %s, "https_port": %s, "url": %s, "relay_user": "%s", "relay_home": "%s"}\n' \
    "$RELAY_PORT" "$RELAY_HTTPS_PORT" "$( [ -n "$RELAY_URL" ] && printf '"%s"' "$RELAY_URL" || printf null )" \
    "$RELAY_USER" "$RELAY_HOME" > "$CONFIG_DIR/relay.json"
  chown root "$CONFIG_DIR/relay.json"; chmod 644 "$CONFIG_DIR/relay.json"
  [ -n "$RELAY_URL" ] && echo "    phones reach the relay at $RELAY_URL"
else
  echo "==> 5/5 relay: skipped (--no-relay)"
  stop_relay
  rm -f "$CONFIG_DIR/relay.json"
fi

if [ "$MIGRATE" = "1" ] && [ -d "$LOGIN_HOME/.agent-auth" ]; then
  echo "==> copying existing state from $LOGIN_HOME/.agent-auth"
  echo "    NOTE: those files were writable by $LOGIN_USER until now. If an agent with a shell has"
  echo "    already run as $LOGIN_USER, check 'devices' afterwards for approvers you do not recognise."
  # broker.json and broker_key.pem are one identity, and relay.json is how the
  # paired phone is reached: without all three the phone would have to be paired again.
  for f in vault.json devices.json broker.json broker_key.pem relay.json policy.toml audit.jsonl sync.json sync_key.pem peers.json; do
    # Read as the login user and written as the service account: root
    # touches neither side, so a link planted on either gets nobody's rights
    # but its planter's.
    if as_owner "$LOGIN_USER" /bin/test -f "$LOGIN_HOME/.agent-auth/$f" \
        && ! as_owner "$SERVICE_USER" /bin/test -e "$SERVICE_HOME/.agent-auth/$f"; then
      as_owner "$LOGIN_USER" /bin/cat "$LOGIN_HOME/.agent-auth/$f" \
        | as_owner "$SERVICE_USER" /bin/sh -c 'umask 077; cat > "$1"; chmod 600 "$1"' sh "$SERVICE_HOME/.agent-auth/$f"
    fi
  done
fi

# Two vaults on one machine look like lost logins: this broker reads its own and never mentions the other.
if as_owner "$LOGIN_USER" /bin/test -s "$LOGIN_HOME/.agent-auth/vault.json"; then
  if ! as_owner "$SERVICE_USER" /bin/test -e "$SERVICE_HOME/.agent-auth/vault.json"; then
    echo "    NOTE: $LOGIN_HOME/.agent-auth holds a vault that this install does not use, so its logins"
    echo "    will not be listed. Run this again with --migrate to copy it. Nothing in it was changed."
  elif ! as_owner "$LOGIN_USER" /bin/cat "$LOGIN_HOME/.agent-auth/vault.json" \
      | as_owner "$SERVICE_USER" /usr/bin/cmp -s - "$SERVICE_HOME/.agent-auth/vault.json"; then
    echo "    NOTE: $LOGIN_HOME/.agent-auth/vault.json is still there and differs from the vault this install"
    echo "    uses. A login missing from 'vault list' may be in it. It was left alone."
  fi
fi

BROKER_NOTE=""
if [ "$(uname -s)" = "Darwin" ]; then
  echo "==> broker service, as $SERVICE_USER, started at boot"
  # Without it the broker starts only when an agent first calls it, and until
  # then the phone finds nobody at this computer. It drops to the service
  # account; its log goes to $SERVICE_HOME/.agent-auth/daemon.log, opened by
  # the broker itself (root writes nothing inside that directory, see above).
  stop_broker
  cat > "$BROKER_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$BROKER_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BINARY</string>
    <string>serve</string>
    <string>--wait</string>
  </array>
  <key>UserName</key><string>$SERVICE_USER</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$SERVICE_HOME</string>
    <key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>WorkingDirectory</key><string>/</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
PLIST
  chown root:wheel "$BROKER_PLIST"; chmod 644 "$BROKER_PLIST"
  plutil -lint "$BROKER_PLIST" >/dev/null || { rm -f "$BROKER_PLIST"; echo "The broker's launchd file did not validate." >&2; exit 1; }
  start_job "$BROKER_LABEL" "$BROKER_PLIST"
  # The first start can download a browser; give it a while before calling it stuck.
  # An open port says little: it opens before the broker has started. It has to answer, and still answer six seconds later.
  UP=0
  if /usr/bin/env -i "$PYTHON" -I -c '
import http.client, signal, sys, time
signal.alarm(170)  # whatever holds the port may answer one byte at a time
def well():
    try:
        c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=3)
        c.request("GET", "/health")
        return c.getresponse().status in (200, 401)
    except Exception:
        return False
end, since = time.monotonic() + 150, None
while time.monotonic() < end:
    since = (since or time.monotonic()) if well() else None
    if since and time.monotonic() - since >= 6:
        sys.exit(0)
    time.sleep(1)
sys.exit(1)' "$PORT"; then UP=1; fi
  if [ "$UP" = "1" ]; then
    echo "    the broker is running on 127.0.0.1:$PORT and will start again at every boot"
  elif [ "$BROKER_ANSWERED" = "1" ] && [ -d "$PREVIOUS" ]; then
    echo "The new version's broker does not answer on 127.0.0.1:$PORT, and the one before did. Its log:" >&2
    echo "  sudo -H -u $SERVICE_USER /bin/cat $SERVICE_HOME/.agent-auth/daemon.log" >&2
    exit 1
  else
    BROKER_NOTE="The broker service was installed but does not answer on 127.0.0.1:$PORT yet.
Its log: sudo -H -u $SERVICE_USER /bin/cat $SERVICE_HOME/.agent-auth/daemon.log"
  fi
fi

# From here on the new version stays.
SETTLED=1
BOOT_BEFORE=""
let_go
rm -rf "$PREVIOUS"

UPDATE_NOTE=""
# Said once, "none" holds for later runs too.
if [ "$UPDATES" = "1" ] && [ -z "$UPDATES_FROM" ] && [ -f "$CONFIG_DIR/no-updates" ]; then UPDATES=0; fi
if [ "$UPDATES" = "0" ]; then : > "$CONFIG_DIR/no-updates"; else rm -f "$CONFIG_DIR/no-updates"; fi
if [ "$UPDATES" = "0" ]; then
  remove_updater
  rm -f "$CONFIG_DIR/update.json"
else
  # Also with no phone yet: pairing one with "agent-auth pair" then allows it in the same scan.
  echo "==> updates approved on your phone (docs/UPDATES.md)"
  # The updater is root's, and does nothing without a phone's signature.
  [ -L "$UPDATE_HOME" ] && { echo "Refusing: $UPDATE_HOME is a link." >&2; exit 1; }
  mkdir -p "$UPDATE_HOME" "$UPDATE_HOME/staged" "$UPDATE_HOME/outbox" "$UPDATE_HOME/inbox"
  chown root "$UPDATE_HOME" "$UPDATE_HOME/staged" "$UPDATE_HOME/outbox"; chmod 755 "$UPDATE_HOME"; chmod 700 "$UPDATE_HOME/staged"
  chgrp "$SERVICE_GROUP" "$UPDATE_HOME/outbox"; chmod 750 "$UPDATE_HOME/outbox"
  chown -h "$SERVICE_USER:$SERVICE_GROUP" "$UPDATE_HOME/inbox"; chmod 700 "$UPDATE_HOME/inbox"
  RELAY_SET=""; [ "$RELAY" = "1" ] && RELAY_SET="$RELAY_USER"
  ENROLLED=0
  as_owner_apart "$SERVICE_USER" "$VENV_PYTHON" -I -m agent_auth.updates \
      | /usr/bin/env -i PATH="$PATH" "$PYTHON" -I "$PREFIX/updater/updater.py" enroll --code "$UPDATES_FROM" --commit "$VERSION_COMMIT" --parts "$PARTS" \
          --set "prefix=$PREFIX" --set "state=$UPDATE_HOME" --set "python=$PYTHON" --set "service_user=$SERVICE_USER" \
          --set "build_user=$BUILD_USER" --set "relay_user=$RELAY_SET" --set "port=$PORT" --set "relay_port=$RELAY_PORT" || ENROLLED=$?
  if [ -f "$CONFIG_DIR/update.json" ]; then
    if [ "$(uname -s)" = "Darwin" ]; then
      cat > "$UPDATER_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$UPDATER_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PYTHON</string>
    <string>-I</string>
    <string>$PREFIX/updater/updater.py</string>
    <string>run</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string></dict>
  <key>WorkingDirectory</key><string>/</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>QueueDirectories</key>
  <array><string>$UPDATE_HOME/inbox</string></array>
  <key>StandardOutPath</key><string>/var/log/agent-auth-updater.log</string>
  <key>StandardErrorPath</key><string>/var/log/agent-auth-updater.log</string>
</dict>
</plist>
PLIST
      chown root:wheel "$UPDATER_PLIST"; chmod 644 "$UPDATER_PLIST"
      plutil -lint "$UPDATER_PLIST" >/dev/null || { rm -f "$UPDATER_PLIST"; echo "The updater's launchd file did not validate." >&2; exit 1; }
    else
      cat > "$UPDATER_UNIT.service" <<UNIT
[Unit]
Description=agent-auth updater (acts only on an update approved on a phone)
# Several requests in a few seconds must not make systemd give up on it for good.
StartLimitIntervalSec=0
After=agent-auth-relay.service

[Service]
Type=oneshot
ExecStart=$PYTHON -I $PREFIX/updater/updater.py run
WorkingDirectory=/
# It starts the broker again after an update, and the broker is to stay.
KillMode=process
# Killed half way (out of memory, say), it has to come back and finish or undo what it was at.
Restart=on-failure
RestartSec=10

# At boot as well, for what a power cut interrupted.
[Install]
WantedBy=multi-user.target
UNIT
      cat > "$UPDATER_UNIT.path" <<UNIT
[Unit]
Description=Requests for the agent-auth updater

[Path]
DirectoryNotEmpty=$UPDATE_HOME/inbox

[Install]
WantedBy=multi-user.target
UNIT
      chmod 644 "$UPDATER_UNIT.service" "$UPDATER_UNIT.path"
    fi
    start_updater || UPDATE_NOTE="agent-auth itself is installed, but the updater could not be started. Run this again."
  fi
  # 3: all is set up, but the code typed was no paired phone's.
  if [ ! -f "$CONFIG_DIR/update.json" ] || { [ "$ENROLLED" != "0" ] && [ "$ENROLLED" != "3" ]; }; then
    UPDATE_NOTE="agent-auth itself is installed, but the updater could not be set up. Run this again."
  elif [ "$ENROLLED" = "3" ] && [ -z "$UPDATE_NOTE" ]; then
    UPDATE_NOTE="agent-auth itself is installed. To let a phone approve updates, run $BINARY pair and scan the code with it."
  fi
fi

cat <<DONE

Installed. The broker now runs as $SERVICE_USER; its files are in $SERVICE_HOME.

  Check it, as $LOGIN_USER:      $BINARY doctor
  Administer it (asks for your password):
                                 sudo -H -u $SERVICE_USER $BINARY vault add https://example.com
  Pair a phone (the same):       $BINARY pair
  Point the agent's MCP config at: $BINARY

Type the full path. An "agent-auth" on your PATH could have been put there by the agent.
DONE
if [ -n "$RELAY_NOTE" ]; then
  printf '\nNOT FINISHED, the relay:\n%s\n' "$RELAY_NOTE"
fi
if [ -n "$PUSH_NOTE" ]; then
  printf '\nNOT FINISHED, push:\n%s\n' "$PUSH_NOTE"
fi
if [ -n "$UPDATE_NOTE" ]; then
  printf '\nNOT FINISHED, updates from your phone:\n%s\n' "$UPDATE_NOTE"
fi
if [ -n "$BROKER_NOTE" ]; then
  printf '\nNOT FINISHED, the broker:\n%s\n' "$BROKER_NOTE"
fi
