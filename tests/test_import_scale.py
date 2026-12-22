"""A large password-manager export through the Mac app's admin call (a real one had 673 sites).

Each stored item used to rewrite and fsync the whole vault file, so an import
was quadratic: about 17 s for 1,000 sites here, and longer than the Mac app's
90 s wait on a Mac. Now the import is one write.
"""

from __future__ import annotations

import os

from test_admin_mac_ops import ok, rig  # noqa: F401  (pytest fixture)

from agent_auth.vault import local

N = 1000


def big_export(n: int = N) -> bytes:
    rows = ["name,url,username,password"] + [f"site{i},https://site{i}.example/login,user{i},pw-{i}-x" for i in range(n)]
    return ("\n".join(rows) + "\n").encode()


def test_a_thousand_sites_import_in_one_vault_write(rig, monkeypatch):  # noqa: F811
    broker, api, app, _home = rig
    export = big_export()
    preview = ok(app.write(api, "vault.import", {}, {"file": export}))
    sites = [s["origin"] for s in preview["preview"]["sites"]]
    assert len(sites) == N

    writes = []
    real = os.replace
    monkeypatch.setattr(local.os, "replace", lambda src, dst: (writes.append(str(dst)), real(src, dst))[1])
    done = ok(app.write(api, "vault.import", {"sites": sites, "confirm": "import"}, {"file": export}))
    assert done["counts"] == {"password": N, "totp": 0, "passkey": 0, "skipped": 0, "logins": N}
    assert len(broker.vault.accounts()) == N
    assert len([w for w in writes if w.endswith("vault.json")]) == 1

    again = ok(app.write(api, "vault.import", {"sites": sites[:10], "confirm": "import"}, {"file": export}))
    assert again["counts"]["skipped"] == 10 and len(broker.vault.accounts()) == N


def test_a_failed_batch_stores_nothing(tmp_path):
    from conftest import Phone

    from agent_auth import state
    from agent_auth.vault.base import PasswordLogin, Secret

    broker = state.load_broker(tmp_path)
    phone = Phone("dev_p", "iPhone")
    broker.devices.add(phone.device_id, phone.name, phone.public_key, phone.enc_public_key)
    try:
        with broker.vault.batch():
            broker.vault.set_password("https://a.example", "default", PasswordLogin("u", Secret("p")))
            raise RuntimeError("stop")
    except RuntimeError:
        pass
    assert broker.vault.accounts() == []
    with broker.vault.batch():
        broker.vault.set_password("https://a.example", "default", PasswordLogin("u", Secret("p")))
    assert [a.origin for a in broker.vault.accounts()] == ["https://a.example"]
