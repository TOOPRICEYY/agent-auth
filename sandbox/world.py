"""The sandbox's world: one throwaway Linux machine playing every part.

    agent (login user)      MCP client -> /opt/agent-auth/bin/agent-auth mcp
                            Chromium + the extension + native messaging host
    agentauth (service)     the broker daemon, installed by scripts/install-separate-user.sh
    agentauthrelay          the relay, started from the systemd unit the installer wrote
    root (stand-ins)        TLS front for the relay (plays `tailscale serve`), fake websites
    aa-phone                the virtual phone (apps/mobile/sandbox): the app's own code

Nothing here runs on a machine anyone cares about: it creates accounts, edits
/etc/hosts and the system's trusted certificates. run.sh puts it in a container.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[1]
AGENT = "aa-agent"
PHONE_USER = "aa-phone"
MAC = sys.platform == "darwin"  # only tests/upgrade_e2e.py uses this file on one
SERVICE = "_agentauth" if MAC else "agentauth"
RELAY_USER = "_agentauthrelay" if MAC else "agentauthrelay"
B = "/opt/agent-auth/bin/agent-auth"
VENV_PY = "/opt/agent-auth/venv/bin/python"
S_HOME = Path("/var/db" if MAC else "/var/lib") / "agent-auth/.agent-auth"
RELAY_HOST = "relay.sandbox.test"
RELAY_HTTPS = 8443
RELAY_URL = f"https://{RELAY_HOST}:{RELAY_HTTPS}"
RELAY_UNIT = Path("/etc/systemd/system/agent-auth-relay.service")
WORK = Path(os.environ.get("SANDBOX_WORK", "/var/tmp/aa-sandbox"))
OUT = Path(os.environ.get("SANDBOX_OUT", str(WORK / "out")))
PHONE_BUNDLE = REPO / "apps/mobile/sandbox/dist/virtual-phone.mjs"


def log(msg: str) -> None:
    print(f"[sandbox] {msg}", flush=True)


def run(cmd: list[str] | str, *, check=True, input: str | None = None, timeout=300, env=None, cwd="/") -> subprocess.CompletedProcess:
    shell = isinstance(cmd, str)
    r = subprocess.run(cmd, shell=shell, capture_output=True, text=True, input=input, timeout=timeout, env=env, cwd=cwd)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd!r} failed ({r.returncode}):\n{r.stdout}\n{r.stderr}")
    return r


def as_service(*args: str, input: str | None = None, check=True, timeout=300) -> subprocess.CompletedProcess:
    """An administrator command: what the person types with sudo in separate-user mode."""
    return run(["sudo", "-H", "-u", SERVICE, B, *args], input=input, check=check, timeout=timeout)


def shell_as(user: str, cmd: str) -> list[str]:
    """The command line that has this account's shell run `cmd`."""
    if MAC:
        return ["sudo", "-n", "-H", "-u", user, "/bin/bash", "-c", cmd]
    # GitHub's machines name its own account's folder there for every account (/etc/environment).
    return ["su", user, "-s", "/bin/bash", "-c", f"unset XDG_CONFIG_HOME; {cmd}"]


def as_agent(cmd: str, check=True, timeout=120) -> subprocess.CompletedProcess:
    return run(shell_as(AGENT, f"cd /tmp && {cmd}"), check=check, timeout=timeout)


def ensure_user(name: str) -> None:
    try:
        pwd.getpwnam(name)
    except KeyError:
        run(["sysadminctl", "-addUser", name] if MAC else ["useradd", "-m", "-s", "/bin/bash", name])
    home = Path(pwd.getpwnam(name).pw_dir)
    if not home.is_dir():
        home.mkdir()
        shutil.chown(home, name)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def until(check, timeout=30.0, what="condition", every=0.2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = check()
        except Exception as e:  # noqa: BLE001 - keep polling, report the last error
            last = e
        if last and not isinstance(last, Exception):
            return last
        time.sleep(every)
    raise AssertionError(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")


# --------------------------------------------------------------------------
# Certificates: a sandbox CA the machine and the phone trust, and a
# certificate for the relay's HTTPS name. Stands in for Tailscale's.


def make_ca(where: Path) -> tuple[Path, Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    where.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-auth sandbox CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, RELAY_HOST)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(RELAY_HOST)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem, cert_pem, key_pem = where / "ca.pem", where / "relay.pem", where / "relay.key"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key_pem.chmod(0o600)
    ca_pem.chmod(0o644)
    return ca_pem, cert_pem, key_pem


def trust_ca(ca_pem: Path) -> None:
    """Make the machine trust the sandbox CA, the way a tailnet's certificates are trusted (they are public)."""
    if Path("/usr/local/share/ca-certificates").is_dir() and shutil.which("update-ca-certificates"):
        shutil.copy(ca_pem, "/usr/local/share/ca-certificates/agent-auth-sandbox.crt")
        run(["update-ca-certificates"])
    else:
        raise RuntimeError("no update-ca-certificates on this machine; run the sandbox in its container (sandbox/run.sh)")


CA_VARS = ("SSL_CERT_FILE", "PIP_CERT", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO")


def normalise_ca_env() -> None:
    """Point certificate variables at the system store when they name a file other accounts cannot read.

    Some build hosts (a proxied cloud session, for one) set SSL_CERT_FILE and
    friends to a bundle under /root. The installer builds as the service
    account, which cannot read it. The bundle's own CA joins the system store
    instead, next to the sandbox CA, and every variable points there.
    """
    for var in CA_VARS:
        value = os.environ.get(var, "")
        if value.startswith("/root/"):
            extra = Path(value)
            if extra.is_file():
                shutil.copy(extra, f"/usr/local/share/ca-certificates/build-host-{var.lower()}.crt")
            os.environ[var] = "/etc/ssl/certs/ca-certificates.crt"
    run(["update-ca-certificates"])
    # The relay's name exists only on this machine: never send it to a proxy.
    for var in ("NO_PROXY", "no_proxy"):
        os.environ[var] = ",".join(x for x in (os.environ.get(var, ""), RELAY_HOST, "localhost", "127.0.0.1") if x)


def map_host() -> None:
    hosts = Path("/etc/hosts").read_text()
    if RELAY_HOST not in hosts:
        with open("/etc/hosts", "a") as f:
            f.write(f"\n127.0.0.1 {RELAY_HOST}\n")


class TlsFront:
    """HTTPS in front of the loopback relay: what `tailscale serve --https=8443` does on a real install."""

    def __init__(self, cert: Path, key: Path, listen: int = RELAY_HTTPS, upstream: int = 8787):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.upstream = upstream
        self.sock = socket.create_server(("127.0.0.1", listen), reuse_port=False)
        self.sock.settimeout(0.5)
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                raw, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw):
        try:
            client = self.ctx.wrap_socket(raw, server_side=True)
            up = socket.create_connection(("127.0.0.1", self.upstream))
        except OSError:
            raw.close()
            return

        def pipe(a, b):
            try:
                while data := a.recv(65536):
                    b.sendall(data)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=pipe, args=(up, client), daemon=True).start()
        pipe(client, up)

    def close(self):
        self._stop = True
        self.sock.close()


# --------------------------------------------------------------------------
# Install and services


def install(push_port: int) -> str:
    """Run the real installer as root, for the agent's login user, with the relay."""
    log("installing in separate-user mode")
    out = run(
        [str(REPO / "scripts/install-separate-user.sh"), "--user", AGENT, "--relay-url", RELAY_URL, "--relay-push", "ntfy"],
        timeout=900,
    )
    return out.stdout + out.stderr


def trust_ca_in_certifi(ca_pem: Path) -> None:
    """Tailscale's certificates come from Let's Encrypt, which certifi already trusts.

    The sandbox's stand-in CA is added to the installed copy's certifi bundle so
    the broker's HTTPS clients trust the relay's name exactly as they would on a
    real machine. (The system store already has it, for urllib and curl.)
    """
    found = run([VENV_PY, "-I", "-c", "import certifi; print(certifi.where())"]).stdout.strip()
    bundle = Path(found)
    text = bundle.read_text()
    pem = ca_pem.read_text()
    if pem not in text:
        bundle.write_text(text.rstrip() + "\n" + pem)


def relay_env(push_port: int) -> dict[str, str]:
    """The relay's environment exactly as its unit file says, plus where ntfy pushes go (the phone)."""
    text = RELAY_UNIT.read_text()
    env = dict(re.findall(r'^Environment="([^=]+)=(.*)"$', text, re.M))
    env["NTFY_URL"] = f"http://127.0.0.1:{push_port}/ntfy"
    return env


def start_relay(push_port: int) -> subprocess.Popen:
    """Start the relay as its unit file says (this container has no systemd), as its own account."""
    text = RELAY_UNIT.read_text()
    exec_start = re.search(r"^ExecStart=(.*)$", text, re.M).group(1).split()
    env = relay_env(push_port)
    argv = ["sudo", "-u", RELAY_USER, "/usr/bin/env", "-i", *[f"{k}={v}" for k, v in env.items()], *exec_start]
    proc = subprocess.Popen(argv, cwd="/", stdout=open(OUT / "relay.log", "ab"), stderr=subprocess.STDOUT)
    until(lambda: httpx.get("http://127.0.0.1:8787/healthz", trust_env=False).status_code == 200, 120, "the relay")
    return proc


def stop_daemon() -> None:
    run(["pkill", "-u", SERVICE, "-f", "agent-auth serve"], check=False)
    until(lambda: run(["pgrep", "-u", SERVICE, "-f", "agent-auth serve"], check=False).returncode != 0, 20, "the daemon to stop")


def restart_daemon() -> None:
    """After a policy change: stop it; the agent's next call starts it again through the sudoers rule."""
    stop_daemon()
    as_agent(f"{B} status >/dev/null")


def write_service_file(name: str, text: str) -> None:
    path = S_HOME / name
    run(["sudo", "-u", SERVICE, "tee", str(path)], input=text)
    run(["chmod", "600", str(path)])


# --------------------------------------------------------------------------
# The virtual phone


class VirtualPhone:
    """apps/mobile/sandbox/virtual-phone.ts, run as its own account, reached over loopback HTTP."""

    def __init__(self, name: str, port: int, ca_pem: Path, topic: str, kind: str = "phone", machine: str = "", push: str = "ntfy"):
        self.name, self.port, self.topic = name, port, topic
        state = WORK / f"phone-{name}"
        state.mkdir(parents=True, exist_ok=True)
        shutil.chown(state, PHONE_USER)
        state.chmod(0o700)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PHONE_STATE": str(state),
            "PHONE_PORT": str(port),
            "PHONE_NAME": name,
            "PHONE_PUSH_TOPIC": topic,
            "PHONE_PUSH": push,
            "PHONE_KIND": kind,
            "PHONE_MACHINE": machine,
            # The phone trusts the relay's certificate as an iPhone trusts Tailscale's: a public CA.
            "NODE_EXTRA_CA_CERTS": str(ca_pem),
            "NO_PROXY": "*",
        }
        node = shutil.which("node")
        self.proc = subprocess.Popen(
            ["sudo", "-u", PHONE_USER, "/usr/bin/env", "-i", *[f"{k}={v}" for k, v in env.items()], node, str(PHONE_BUNDLE)],
            cwd="/",
            stdout=open(OUT / f"phone-{name}.log", "ab"),
            stderr=subprocess.STDOUT,
        )
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=60)
        until(lambda: self.http.get("/health").status_code == 200, 20, f"the virtual phone {name}")

    def call(self, method: str, path: str, body: dict | None = None, ok=True) -> dict:
        r = self.http.request(method, path, json=body)
        if ok and r.status_code != 200:
            raise AssertionError(f"phone {self.name} {path} -> {r.status_code}: {r.text}")
        return r.json()

    def pair(self, uri: str, ok=True) -> dict:
        return self.call("POST", "/pair", {"uri": uri}, ok=ok)

    def scan(self, uri: str) -> dict:
        return self.call("POST", "/scan", {"uri": uri})

    def state(self) -> dict:
        return self.call("GET", "/state")

    def inbox(self) -> dict:
        return self.call("GET", "/inbox")

    def wait_for(self, kind: str, timeout=60.0, **match) -> dict:
        def find():
            for item in self.inbox()["items"]:
                if item["kind"] == kind and all(item.get(k) == v for k, v in match.items()):
                    return item
            return None

        return until(find, timeout, f"a {kind} request on {self.name}", every=0.3)

    def decide(self, request_id: str, verdict="approve", ok=True, **extra) -> dict:
        return self.call("POST", "/decide", {"id": request_id, "verdict": verdict, **extra}, ok=ok)

    def admin(self, op: str, args: dict | None = None, *, write=False, prompt: str | None = None, interactive=False, ok=True, **extra) -> dict:
        return self.call("POST", "/admin", {"op": op, "args": args or {}, "write": write, "prompt": prompt, "interactive": interactive, **extra}, ok=ok)

    def cancel_next_prompts(self, n: int) -> None:
        self.call("POST", "/biometrics", {"cancel_next": n})

    def prompts(self) -> list[dict]:
        return self.state()["prompts"]

    def card(self) -> str:
        return self.call("GET", "/card")["uri"]

    def close(self):
        self.proc.terminate()


def pair_phone(phone: VirtualPhone, *extra: str) -> tuple[str, dict]:
    """`agent-auth pair` as the administrator, the phone "scanning" the link it prints."""
    proc = subprocess.Popen(
        ["sudo", "-H", "-u", SERVICE, B, "pair", *extra], cwd="/", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    lines: list[str] = []
    uri = None
    for line in proc.stdout:
        lines.append(line)
        if line.startswith("agentauth://pair#"):
            uri = line.strip()
            break
    assert uri, "pair printed no link:\n" + "".join(lines)
    answer = phone.pair(uri)
    rest, _ = proc.communicate(timeout=60)
    lines.append(rest)
    assert proc.returncode == 0, "pair failed:\n" + "".join(lines)
    return "".join(lines), answer


# --------------------------------------------------------------------------
# The agent: an MCP client speaking to `agent-auth mcp` as the login user


class Agent:
    """One MCP session over stdio, kept open on a background event loop."""

    def __init__(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._loop.run_forever, daemon=True).start()
        command, *args = shell_as(AGENT, f"cd /tmp && exec {B} mcp")
        params = StdioServerParameters(command=command, args=args, env={"PATH": "/usr/bin:/bin"})
        self._ready = threading.Event()
        self._done = None
        self.session = None

        async def hold():
            async with stdio_client(params, errlog=open(OUT / "agent-mcp.log", "a")) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    self.session = session
                    self._done = asyncio.Event()
                    self._ready.set()
                    await self._done.wait()

        self._task = asyncio.run_coroutine_threadsafe(hold(), self._loop)
        if not self._ready.wait(120):
            raise RuntimeError(f"the MCP server did not start: {self._task}")

    def tools(self) -> list[str]:
        result = asyncio.run_coroutine_threadsafe(self.session.list_tools(), self._loop).result(60)
        return sorted(t.name for t in result.tools)

    def call(self, tool: str, timeout=240, **args) -> str:
        return self.text(self.call_async(tool, **args), timeout)

    async def _call(self, tool: str, args: dict):
        """As an agent does it: told that the answer is still waiting, call again."""
        while True:
            result = await self.session.call_tool(tool, args)
            if not getattr(result.content[0] if result.content else None, "text", "").startswith("waiting:"):
                return result

    def call_async(self, tool: str, **args):
        """Start a tool call and return its future: the agent waits while the phone decides."""
        return asyncio.run_coroutine_threadsafe(self._call(tool, args), self._loop)

    @staticmethod
    def text(future, timeout=240) -> str:
        result = future.result(timeout)
        return "\n".join(getattr(c, "text", "") for c in result.content)

    def close(self):
        if self._done is not None:
            self._loop.call_soon_threadsafe(self._done.set)
        try:
            self._task.result(10)
        except Exception:
            pass
        self._loop.call_soon_threadsafe(self._loop.stop)
