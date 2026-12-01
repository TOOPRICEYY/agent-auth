"""A stable identifier for this computer, so "approver on the same machine" can be recognised.

Both the broker and a desktop approver app read the same operating-system
identifier and hash it the same way. Equal results mean they share a machine.
The hash, not the raw identifier, is what gets stored and sent: the raw value
is a hardware serial of sorts and has no business leaving the machine.

This is a declaration, not proof. A broker that has been tampered with can lie
about it. It exists to stop the honest mistake and the default-on convenience
of approving, on one computer, a login requested by an agent on that same
computer; the approver app applies the same check on its side.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

_DOMAIN = b"agent-auth/machine-id/v1\0"


def _raw() -> str:
    try:
        if sys.platform == "darwin":
            out = subprocess.run(
                ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, text=True, timeout=5
            ).stdout
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            return m.group(1) if m else ""
        if sys.platform.startswith("linux"):
            for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                if Path(path).exists():
                    return Path(path).read_text().strip()
            return ""
        if sys.platform == "win32":
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def fingerprint(raw: str) -> str:
    """Hash of an OS machine identifier. Lower-cased first, since systems differ in how they print it."""
    return hashlib.sha256(_DOMAIN + raw.strip().lower().encode()).hexdigest()[:32] if raw.strip() else ""


@lru_cache(maxsize=1)
def machine_id() -> str:
    """Empty if the system offers no identifier; then nothing is ever treated as "same machine"."""
    return fingerprint(_raw())
