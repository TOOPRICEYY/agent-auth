"""The relay as a service on this computer: installed once, started at boot.

The relay is the mailbox between the broker and your phone. Nothing reaches
the phone without it, so it is installed with everything else instead of being
started by hand. The shape, and why:

  * The relay listens on loopback only (127.0.0.1). By itself that is
    reachable from this machine and nowhere else.
  * `tailscale serve` puts HTTPS in front of it, on this machine's tailnet
    name (`<machine>.<tailnet>.ts.net`), with a real certificate. Only devices
    in your tailnet can connect. The phone needs HTTPS: iOS and Android refuse
    plain http from an app, whatever network it travels over.
  * The broker, being on the same machine, talks to the loopback address and
    does not depend on the tailnet for its own half.
  * Creating a mailbox takes an admin token. The broker has a copy; the agent
    does not (in separate-user mode it cannot read either copy).

Two installations use this file. Separate-user mode: the installer script
runs the relay as a third account of its own, since it is the one piece that
answers the network. Ordinary mode: `agent-auth relay install` runs it as you.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from agent_auth import separate

PORT = 8787
HTTPS_PORT = 8443
LABEL = "com.agentauth.relay"
UNIT = "agent-auth-relay.service"
TOKEN_NAME = "relay-admin.token"
USER_CONFIG_NAME = "local-relay.json"

# Fixed places only. Looking `tailscale` up on PATH would run whatever an
# agent put there first.
_TAILSCALE = (
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/usr/bin/tailscale",
    "/usr/sbin/tailscale",
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
)


class RelayProblem(Exception):
    """Something the person has to fix, said in a sentence they can act on."""


@dataclass(frozen=True)
class LocalRelay:
    port: int
    url: str | None  # the HTTPS address the phone uses; None until a front is set up
    https_port: int
    token_path: Path
    relay_user: str | None = None  # separate-user mode: the account the relay runs as
    relay_home: str | None = None

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def token(self) -> str:
        try:
            return self.token_path.read_text().strip()
        except OSError as e:
            raise RelayProblem(f"cannot read the relay's admin token at {self.token_path}: {e}") from e


def system_config_path() -> Path:
    return separate.CONFIG_DIR / "relay.json"


def load(home: Path) -> LocalRelay | None:
    """The relay installed on this computer, or None if there is none."""
    path = system_config_path()
    if separate.load() is not None and path.exists():
        if not separate._trusted(path):
            raise SystemExit(f"{path} is not owned by root, or is writable by others. Refusing to use it.")
    else:
        path = home / USER_CONFIG_NAME
        if not path.exists():
            return None
    try:
        raw = json.loads(path.read_text())
        return LocalRelay(
            int(raw.get("port", PORT)),
            str(raw["url"]).rstrip("/") if raw.get("url") else None,
            int(raw.get("https_port", HTTPS_PORT)),
            home / TOKEN_NAME,
            raw.get("relay_user"),
            raw.get("relay_home"),
        )
    except (ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"{path} is damaged ({e}). Install the relay again.") from e


# --- Tailscale ---------------------------------------------------------------


def find_tailscale() -> str | None:
    override = os.environ.get("AGENT_AUTH_TAILSCALE")  # tests, and unusual installs
    if override:
        return override
    return next((p for p in _TAILSCALE if os.access(p, os.X_OK)), None)


def _tailscale(exe: str, *args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([exe, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        raise RelayProblem(f"could not run {exe}: {e}") from e


def tailnet_name(exe: str) -> str:
    """This machine's HTTPS-capable name on the tailnet, or a RelayProblem saying what is missing."""
    r = _tailscale(exe, "status", "--json")
    try:
        status = json.loads(r.stdout)
    except ValueError:
        raise RelayProblem(f"Tailscale did not answer ({(r.stderr or r.stdout).strip()[:200]}). Is it running?") from None
    if status.get("BackendState") != "Running":
        raise RelayProblem(f"Tailscale is installed but not connected (state: {status.get('BackendState')}). Sign in, then run this again.")
    name = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
    if not name:
        raise RelayProblem("this tailnet has no MagicDNS names. Turn on MagicDNS in the Tailscale admin console (DNS page).")
    if name not in (status.get("CertDomains") or []):
        raise RelayProblem(
            "HTTPS certificates are not enabled for your tailnet, and the phone app can only use HTTPS. "
            "In the Tailscale admin console open DNS and turn on 'HTTPS Certificates', then run this again."
        )
    return name


def front(port: int = PORT, https_port: int = HTTPS_PORT) -> str:
    """Put `tailscale serve` (HTTPS, tailnet only) in front of the loopback relay. Returns the URL."""
    exe = find_tailscale()
    if exe is None:
        raise RelayProblem(
            "Tailscale is not installed. The phone reaches the relay over your tailnet, so install Tailscale "
            "on this computer and the phone (tailscale.com/download), then run this again. "
            "To put your own HTTPS address in front of the relay instead, pass it with --url."
        )
    name = tailnet_name(exe)
    # --bg: kept by tailscaled itself, across restarts of it and of this machine.
    r = _tailscale(exe, "serve", "--bg", f"--https={https_port}", f"http://127.0.0.1:{port}")
    if r.returncode != 0:
        raise RelayProblem(f"`tailscale serve` refused: {(r.stderr or r.stdout).strip()[:400]}")
    if funnel_on(exe, https_port):
        raise RelayProblem(
            f"Tailscale Funnel is on for port {https_port}: that would publish the relay to the whole internet. "
            f"Turn it off with: tailscale funnel --https={https_port} off"
        )
    return f"https://{name}:{https_port}"


def funnel_on(exe: str, https_port: int) -> bool:
    """True when Tailscale would accept connections for this port from outside the tailnet."""
    try:
        config = json.loads(_tailscale(exe, "serve", "status", "--json").stdout or "{}")
    except (ValueError, RelayProblem):
        return False
    return any(on and str(k).endswith(f":{https_port}") for k, on in (config.get("AllowFunnel") or {}).items())


# --- Service definitions -----------------------------------------------------


def relay_env(*, port: int, state: Path, token_file: Path, push: str, apns: dict | None = None) -> dict[str, str]:
    env = {
        "RELAY_HOST": "127.0.0.1",
        "RELAY_PORT": str(port),
        "RELAY_STATE": str(state),
        "RELAY_ADMIN_TOKEN_FILE": str(token_file),
        "RELAY_PUSH": push,
    }
    if apns:
        # Where the key is, and who it speaks for. Not the key: a service
        # definition is readable by every user on the machine.
        env |= {
            "APNS_KEY_FILE": apns["key_file"],
            "APNS_KEY_ID": apns["key_id"],
            "APNS_TEAM_ID": apns["team_id"],
            "APNS_TOPIC": apns["topic"],
        }
    return env


# --- Apple push (APNs), straight from the relay --------------------------------

APNS_TOPIC = "com.gabrielprice.agentauth"  # the app's bundle id (apps/mobile/app.json)
APNS_CONFIG = "apns.json"


def check_apns_key(key: Path, team_id: str, key_id: str = "") -> tuple[bytes, str]:
    """Read an AuthKey_<KEY ID>.p8 and check it is one. Returns its bytes and its key id."""
    import re

    from agent_auth_relay.push import ApnsKey

    if not key_id:
        named = re.fullmatch(r"AuthKey_([A-Z0-9]{10})\.p8", key.name)
        if not named:
            raise RelayProblem(f"{key.name} is not named AuthKey_<KEY ID>.p8 as Apple names it; pass --apns-key-id too")
        key_id = named.group(1)
    try:
        pem = key.read_bytes()
        ApnsKey(pem, key_id, team_id).token()  # signs once: a key that cannot sign fails here, not at 3 a.m.
    except (OSError, ValueError) as e:
        raise RelayProblem(f"{key} is not a usable APNs key: {e}") from e
    return pem, key_id


def keep_apns_key(state_dir: Path, key: Path, team_id: str, topic: str, key_id: str = "") -> dict:
    """Copy the key into the relay's own directory, readable by it only, and remember the rest."""
    pem, key_id = check_apns_key(key, team_id, key_id)
    dest = state_dir / f"AuthKey_{key_id}.p8"
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(pem)
    settings = {"key_file": str(dest), "key_id": key_id, "team_id": team_id, "topic": topic}
    (state_dir / APNS_CONFIG).write_text(json.dumps(settings, indent=2))
    return settings


def update_apns(state_dir: Path, settings: dict, *, topic: str | None = None, team_id: str | None = None) -> dict:
    """A new topic or team for the key already installed: remember it, or the next plain reinstall brings the old one back."""
    changed = {**settings, "topic": topic or settings["topic"], "team_id": team_id or settings["team_id"]}
    if changed != settings:
        (state_dir / APNS_CONFIG).write_text(json.dumps(changed, indent=2))
    return changed


def saved_apns(state_dir: Path) -> dict | None:
    try:
        settings = json.loads((state_dir / APNS_CONFIG).read_text())
    except (OSError, ValueError):
        return None
    return settings if Path(settings.get("key_file", "")).is_file() else None


def launchd_plist(program: list[str], env: dict[str, str], *, log: Path, user: str | None) -> str:
    """A launchd job. With `user` it is a system LaunchDaemon that drops to that account."""
    args = "".join(f"\n    <string>{escape(a)}</string>" for a in program)
    envs = "".join(f"\n    <key>{escape(k)}</key><string>{escape(v)}</string>" for k, v in env.items())
    as_user = f"\n  <key>UserName</key><string>{escape(user)}</string>" if user else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>{args}
  </array>
  <key>EnvironmentVariables</key>
  <dict>{envs}
  </dict>{as_user}
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>{escape(str(log))}</string>
  <key>StandardErrorPath</key><string>{escape(str(log))}</string>
</dict>
</plist>
"""


def systemd_unit(program: list[str], env: dict[str, str], *, state_dir: Path, user: str | None) -> str:
    """A systemd service. With `user` it is a system unit; the sandboxing lines only apply there."""
    envs = "".join(f'Environment="{k}={v}"\n' for k, v in env.items())
    lines = f"""[Unit]
Description=agent-auth relay (mailbox between the broker and your phone)
After=network.target

[Service]
ExecStart={" ".join(program)}
{envs}Restart=always
RestartSec=5
"""
    if user:
        # The one piece that answers the network gets the least: its own
        # account, no way to gain privileges, and a read-only view of the
        # machine apart from its own directory.
        lines += f"""User={user}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths={state_dir}
"""
    return lines + f"\n[Install]\nWantedBy={'multi-user.target' if user else 'default.target'}\n"


# --- Ordinary (same-user) install ---------------------------------------------


# The separate-user relay's log on macOS. The installer makes it, in a folder of
# root's, so that the relay's account cannot put a link in its place.
SYSTEM_LOG = Path("/var/log/agent-auth-relay.log")


def tls_context():
    """Certificates to trust: the system's, plus certifi's.

    The python.org build for macOS ships with no certificate store of its own
    until someone runs "Install Certificates.command", so an HTTPS check would
    fail with CERTIFICATE_VERIFY_FAILED against a perfectly good certificate.
    certifi comes with httpx, which agent-auth already depends on. The installer
    runs this file without it; then it is the system's list.
    """
    import ssl

    context = ssl.create_default_context()
    try:
        import certifi

        context.load_verify_locations(cafile=certifi.where())
    except (ImportError, OSError):
        try:
            context.load_verify_locations(cafile="/etc/ssl/cert.pem")  # macOS has it, whatever Python is used
        except OSError:
            pass
    return context


def healthy(base_url: str, timeout: float = 3) -> bool:
    try:
        context = tls_context() if base_url.startswith("https:") else None
        # This computer itself is never asked through a proxy, which macOS may have set for everything.
        proxies = [urllib.request.ProxyHandler({})] if base_url.startswith("http://127.0.0.1:") else []
        ask = urllib.request.build_opener(*proxies, urllib.request.HTTPSHandler(context=context))
        with ask.open(f"{base_url}/healthz", timeout=timeout) as r:
            return r.status == 200
    except (OSError, urllib.error.URLError, ValueError):
        return False


# A first start on a fresh install can take a minute or more: nothing has
# been compiled yet, and the code is in a directory the relay cannot write to.
START_WAIT_S = 120


def wait_healthy(base_url: str, seconds: float, *, progress: bool = False) -> bool:
    start = time.time()
    said = start
    while time.time() < start + seconds:
        if healthy(base_url):
            return True
        if progress and time.time() - said >= 15:
            said = time.time()
            print(f"    still starting ({int(said - start)}s)...", file=sys.stderr, flush=True)
        time.sleep(0.3)
    return False


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)


def _user_service_paths() -> tuple[Path, Path]:
    return (
        Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist",
        Path.home() / ".config" / "systemd" / "user" / UNIT,
    )


def install_user(
    home: Path,
    *,
    port: int = PORT,
    https_port: int = HTTPS_PORT,
    url: str | None = None,
    push: str | None = None,
    apns_key: Path | None = None,
    apns_team: str | None = None,
    apns_topic: str | None = None,
    apns_key_id: str = "",
) -> int:
    if separate.load() is not None:
        print("Separate-user mode is installed: its installer sets the relay up as a service of its own.")
        print("Run it again:  sudo scripts/install-separate-user.sh")
        return 1
    try:
        import agent_auth_relay  # noqa: F401
    except ImportError:
        print("The relay package is not installed next to agent-auth. From the repository:")
        print("  pip install -e services/relay        (or: uv pip install -e services/relay)")
        return 1

    token_file = home / TOKEN_NAME
    if not token_file.exists():
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    state_dir = home / "relay"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    apns = saved_apns(state_dir)
    if apns_key is not None:
        team = apns_team or (apns or {}).get("team_id")
        if not team:
            print("Pass your Apple team id with --apns-team (Membership details in the Apple Developer account).")
            return 1
        try:
            apns = keep_apns_key(state_dir, apns_key.expanduser(), team, apns_topic or APNS_TOPIC, apns_key_id)
        except RelayProblem as e:
            print(str(e))
            return 1
        print(f"APNs key {apns['key_id']} kept in {state_dir}, readable by you only. You may delete your copy.")
    elif apns is not None:
        apns = update_apns(state_dir, apns, topic=apns_topic, team_id=apns_team)
    push = push or ("apns" if apns else "expo")
    if "apns" in push.split(",") and apns is None:
        print("Push through Apple needs the key from your Apple Developer account:")
        print("  agent-auth relay install --apns-key ~/Downloads/AuthKey_XXXXXXXXXX.p8 --apns-team TEAMID")
        return 1
    program = [sys.executable, "-m", "agent_auth_relay.app"]
    env = relay_env(
        port=port, state=state_dir / "mailboxes.json", token_file=token_file, push=push,
        apns=apns if "apns" in push.split(",") else None,
    )
    plist, unit = _user_service_paths()

    if sys.platform == "darwin":
        plist.parent.mkdir(parents=True, exist_ok=True)
        plist.write_text(launchd_plist(program, env, log=state_dir / "relay.log", user=None))
        domain = f"gui/{os.getuid()}"
        _run("/bin/launchctl", "bootout", f"{domain}/{LABEL}")  # a previous copy, if any
        # bootout returns before the job is gone; a bootstrap in that window fails with EIO.
        for _ in range(40):
            if _run("/bin/launchctl", "print", f"{domain}/{LABEL}").returncode != 0:
                break
            time.sleep(0.25)
        r = _run("/bin/launchctl", "bootstrap", domain, str(plist))
        if r.returncode != 0:
            time.sleep(2)
            r = _run("/bin/launchctl", "bootstrap", domain, str(plist))
        if r.returncode != 0:
            print(f"launchd would not load {plist}: {r.stderr.strip()}")
            return 1
    else:
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(systemd_unit(program, env, state_dir=state_dir, user=None))
        _run("systemctl", "--user", "daemon-reload")
        r = _run("systemctl", "--user", "enable", "--now", UNIT)
        if r.returncode != 0:
            print(f"systemd would not start the relay: {r.stderr.strip()}")
            print(f"The unit is at {unit}. Without a systemd user session, start it yourself:")
            print("  " + " ".join(f"{k}={v}" for k, v in env.items()) + " " + " ".join(program))
            return 1
        _run("systemctl", "--user", "restart", UNIT)  # pick up a changed unit
    local = f"http://127.0.0.1:{port}"
    if not wait_healthy(local, START_WAIT_S, progress=True):
        print(f"The relay was installed but does not answer on {local}. Its log is in {state_dir}.")
        return 1
    print(f"The relay is running on {local} and will start again at login.")

    problem = None
    if url is None:
        try:
            url = front(port, https_port)
        except RelayProblem as e:
            problem = str(e)
    config = {"port": port, "https_port": https_port, **({"url": url.rstrip("/")} if url else {})}
    path = home / USER_CONFIG_NAME
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    if problem:
        print(f"Not finished: {problem}")
        print("Then run `agent-auth relay install` again. Until then a phone cannot reach it.")
        return 1
    print(f"Phones reach it at {url} (HTTPS, inside your tailnet only).")
    print("Next: agent-auth pair")
    return 0


def uninstall_user(home: Path) -> int:
    plist, unit = _user_service_paths()
    if sys.platform == "darwin":
        _run("/bin/launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}")
        plist.unlink(missing_ok=True)
    else:
        _run("systemctl", "--user", "disable", "--now", UNIT)
        unit.unlink(missing_ok=True)
    config = load(home) if (home / USER_CONFIG_NAME).exists() else None
    exe = find_tailscale()
    if config and config.url and exe:
        _tailscale(exe, "serve", f"--https={config.https_port}", "off")
    (home / USER_CONFIG_NAME).unlink(missing_ok=True)
    print("The relay service was removed. Its mailboxes and token were kept in", home)
    return 0


# --- Checks, shared by `relay status` and `doctor` ------------------------------


def _lan_address() -> str | None:
    """The address this machine uses on its ordinary network, if it has one. Sends nothing."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # a documentation address: only asks the kernel which route it would take
        address = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    from agent_auth.sync import tailnet

    return None if tailnet.is_loopback(address) or tailnet.is_tailnet(address) else address


def _answers(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=1.5):
            return True
    except OSError:
        return False


def push_trouble(config: LocalRelay) -> str | None:
    """What keeps the relay from waking a phone although it was set up to, in words; None if nothing is known to."""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{config.local_url}/healthz", timeout=3) as r:
            said = json.load(r)
        on, failed = set(said.get("push", [])), set(said.get("push_failed", []))
    except (OSError, ValueError, AttributeError, TypeError):
        return None  # not answering is reported on its own
    # A relay from before push_failed says only what is on. The installer's
    # record of the key says what should be.
    if (separate.CONFIG_DIR / "relay-apns").exists() and "apns" not in on:
        failed.add("apns")
    if "apns" in failed:
        return (
            "push through Apple is set up but off: the relay could not load its APNs key, so no phone rings. "
            "Install the key again (--relay-apns-key, or `agent-auth relay install --apns-key`)"
        )
    if failed:
        return f"push is set up but off ({', '.join(sorted(failed))}), so no phone rings; the relay's log says why"
    return None


def check(config: LocalRelay) -> tuple[list[str], list[str]]:
    """(what is fine, what is wrong), each a list of sentences."""
    notes: list[str] = []
    problems: list[str] = []
    if healthy(config.local_url):
        notes.append(f"the relay is running on {config.local_url}")
    else:
        problems.append(f"the relay does not answer on {config.local_url}; the phone cannot be asked anything")
    push_problem = push_trouble(config)
    if push_problem:
        problems.append(push_problem)
    lan = _lan_address()
    if lan and _answers(lan, config.port):
        problems.append(
            f"the relay answers on {lan}:{config.port}, your ordinary network address; it should listen on loopback only"
        )
    elif lan:
        notes.append(f"the relay is not reachable on your ordinary network address ({lan})")
    if not config.url:
        problems.append("the relay has no HTTPS address yet, so a phone cannot reach it; run the relay install again")
    elif not config.url.startswith("https://"):
        problems.append(f"the relay's address {config.url} is not HTTPS; the phone app will refuse it")
    elif healthy(config.url, timeout=8):
        notes.append(f"phones reach the relay at {config.url}")
    else:
        problems.append(f"{config.url} does not answer; is Tailscale connected, and `tailscale serve` still set?")
    exe = find_tailscale()
    if exe and config.url and funnel_on(exe, config.https_port):
        problems.append(
            f"Tailscale Funnel is on for port {config.https_port}: the relay is published to the whole internet. "
            f"Turn it off: tailscale funnel --https={config.https_port} off"
        )
    if config.relay_home and os.access(config.relay_home, os.R_OK):
        problems.append(f"you can read {config.relay_home}, the relay's own directory")
    return notes, problems


def status(home: Path) -> int:
    try:
        config = load(home)
    except PermissionError:
        config = None
    if config is None:
        print("No relay is installed on this computer. Install one with: agent-auth relay install")
        return 1
    notes, problems = check(config)
    for line in notes:
        print(f"  ok       {line}")
    for line in problems:
        print(f"  PROBLEM  {line}")
    return 1 if problems else 0


# --- For the separate-user installer -------------------------------------------
# It is a shell script running as root. These print what it needs, so the
# service definitions exist in one place.


def _main(argv: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="python -m agent_auth.relay_service")
    sub = p.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("unit")
    u.add_argument("--kind", choices=["launchd", "systemd"], required=True)
    u.add_argument("--program", required=True)
    u.add_argument("--user", required=True)
    u.add_argument("--home", required=True)
    u.add_argument("--port", type=int, default=PORT)
    u.add_argument("--push", default="expo")
    u.add_argument("--apns-key-id", default="")
    u.add_argument("--apns-team", default="")
    u.add_argument("--apns-topic", default=APNS_TOPIC)
    c = sub.add_parser("check-apns")
    c.add_argument("--key", required=True)
    c.add_argument("--team", required=True)
    c.add_argument("--key-id", default="")
    f = sub.add_parser("front")
    f.add_argument("--port", type=int, default=PORT)
    f.add_argument("--https-port", type=int, default=HTTPS_PORT)
    sub.add_parser("tailscale-path")
    w = sub.add_parser("wait")
    w.add_argument("--port", type=int, default=PORT)
    args = p.parse_args(argv)
    if args.cmd == "unit":
        home = Path(args.home)
        apns = None
        if args.apns_key_id:
            apns = {"key_file": str(home / f"AuthKey_{args.apns_key_id}.p8"), "key_id": args.apns_key_id,
                    "team_id": args.apns_team, "topic": args.apns_topic}
        env = relay_env(port=args.port, state=home / "mailboxes.json", token_file=home / "admin.token", push=args.push,
                        apns=apns)
        if args.kind == "launchd":
            print(launchd_plist([args.program], env, log=SYSTEM_LOG, user=args.user), end="")
        else:
            print(systemd_unit([args.program], env, state_dir=home, user=args.user), end="")
        return 0
    if args.cmd == "check-apns":
        try:
            print(check_apns_key(Path(args.key), args.team, args.key_id)[1])
        except RelayProblem as e:
            print(str(e), file=sys.stderr)
            return 1
        return 0
    if args.cmd == "tailscale-path":
        print(find_tailscale() or "")
        return 0
    if args.cmd == "wait":
        return 0 if wait_healthy(f"http://127.0.0.1:{args.port}", START_WAIT_S, progress=True) else 1
    try:
        print(front(args.port, args.https_port))
    except RelayProblem as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
