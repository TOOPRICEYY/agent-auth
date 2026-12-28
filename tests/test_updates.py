"""Updates approved on a phone: what the updater accepts, and what the broker hands it.

The whole of it, with real accounts and a real install, is tests/updates_e2e.py.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from agent_auth import separate, updates
from agent_auth.approvals import signing
from agent_auth.approvals.canonical import canonical_bytes
from conftest import Phone
from test_admin_api import App, rig  # noqa: F401  (a fixture)

REPO = Path(__file__).resolve().parents[1]
VECTOR = json.loads((REPO / "protocol/testvectors/update-v1.json").read_text())

spec = importlib.util.spec_from_file_location("aa_updater", REPO / "scripts/updater.py")
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)

A, B, C = "a" * 40, "b" * 40, "c" * 40


def config(phone=None, **over) -> dict:
    who = {"device_id": phone.device_id, "name": phone.name, "public_key": phone.public_key} if phone else {
        "device_id": "dev_vector", "name": "v", "public_key": VECTOR["public_key"]}
    return {"broker_id": "brk_vector", "repo": "TOOPRICEYY/agent-auth", "branch": "main", "approvers": [who], **over}


NOW = VECTOR["approval"]["issued_at"] + 5


def test_the_three_programs_agree_on_what_is_signed():
    a = VECTOR["approval"]
    assert updater.canonical(a) == canonical_bytes(a)
    assert updater.key_code(VECTOR["public_key"]) == updates.key_code(VECTOR["public_key"]) == VECTOR["code"]
    assert updater.check_approval(config(), VECTOR, now=NOW, used={}) == a
    assert signing.verify(VECTOR["public_key"], a, VECTOR["sig"])
    from agent_auth.admin_api.update_ops import FIELDS

    assert FIELDS == set(updater.APPROVAL) == set(a)
    assert updater.selftest() == 0


@pytest.mark.parametrize("field, value", [
    ("digest", "0" * 64), ("to_commit", A), ("broker_id", "brk_x"), ("updater_changes", False), ("expires_at", NOW + 9999), ("action", "rollback"),
])
def test_nothing_can_be_changed_after_signing(field, value):
    with pytest.raises(updater.Refused, match="signature"):
        updater.check_approval(config(), {**VECTOR, "approval": {**VECTOR["approval"], field: value}}, now=NOW, used={})


def signed(phone: Phone, **over) -> dict:
    a = {**VECTOR["approval"], "device_id": phone.device_id, "issued_at": NOW, "expires_at": NOW + 300, **over}
    return {"approval": a, "sig": signing.sign(phone.key, a)}


@pytest.mark.parametrize("over, why", [
    ({"broker_id": "brk_other"}, "another computer"),
    ({"repo": "someone/else"}, "another repository"),
    ({"kind": "admin_call"}, "not an approval"),
    ({"expires_at": NOW - 1}, "run out"),
    ({"expires_at": NOW + 86400}, "run out"),
    ({"issued_at": NOW + 500, "expires_at": NOW + 600}, "run out"),
    ({"v": True}, "expected fields"),
    ({"extra": 1}, "expected fields"),
    ({"id": "short"}, "usable id"),
])
def test_a_true_signature_on_the_wrong_thing(phone, over, why):
    with pytest.raises(updater.Refused, match=why):
        updater.check_approval(config(phone), signed(phone, **over), now=NOW, used={})


def test_only_a_phone_on_the_list_and_only_once(phone):
    good = signed(phone)
    updater.check_approval(config(phone), good, now=NOW, used={})
    with pytest.raises(updater.Refused, match="used before"):
        updater.check_approval(config(phone), good, now=NOW, used={good["approval"]["id"]: NOW + 1})
    with pytest.raises(updater.Refused, match="may not update"):
        updater.check_approval(config(), good, now=NOW, used={})
    other = Phone(phone.device_id)  # the right name with another key
    with pytest.raises(updater.Refused, match="signature"):
        updater.check_approval(config(phone), signed(other), now=NOW, used={})


def taken_over(tree: Path, to: Path) -> Path:
    """`tree` as the build account packs it, and as root writes it out."""
    packed = to.with_suffix(".tar")
    with open(packed, "wb") as out:
        subprocess.run([sys.executable, "-I", "-c", updater.PACK, str(tree)], stdout=out, check=True)
    with open(packed, "rb") as f:
        updater.unpack(f, to)
    return to


def test_a_tree_from_the_build_account_cannot_reach_outside(tmp_path):
    def tree(name):
        d = tmp_path / name
        (d / "bin").mkdir(parents=True)
        (d / "bin/run").write_text("x")
        return d

    good = tree("good")
    os.utime(good / "bin/run", (1000, 1000))
    (good / "bin/run").chmod(0o4777)
    (good / "bin").chmod(0o777)
    (good / "lib").symlink_to("bin")
    out = taken_over(good, tmp_path / "out")
    st = (out / "bin/run").stat()
    assert (st.st_mode & 0o7777, st.st_mtime, st.st_nlink) == (0o755, 1000, 1)  # Python compares the time with its compiled files
    assert (out / "bin").stat().st_mode & 0o7777 == 0o755 and (out / "lib/run").read_text() == "x"
    etc = tree("etc")
    (etc / "etc").symlink_to("/etc")
    with pytest.raises(updater.Refused, match="link out"):
        taken_over(etc, tmp_path / "out2")
    two = tree("two")
    os.link(two / "bin/run", two / "mine")
    with pytest.raises(updater.Refused, match="second name"):
        taken_over(two, tmp_path / "out3")
    pipe = tree("pipe")
    os.mkfifo(pipe / "p")
    with pytest.raises(updater.Refused, match="not a file"):
        taken_over(pipe, tmp_path / "out4")


def member_of(name: str, kind=tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    m = tarfile.TarInfo(name)
    m.type, m.linkname = kind, link
    return m


@pytest.mark.parametrize("members", [
    [member_of("../out")],
    [member_of("/tmp/aa-out")],
    [member_of("d", tarfile.SYMTYPE, "/tmp"), member_of("d/out")],
    [member_of("f"), member_of("f")],
    [member_of("f", tarfile.SYMTYPE, "/tmp/aa-out"), member_of("f")],
    [member_of("f", tarfile.CHRTYPE)],
])
def test_a_pack_made_by_hand_cannot_either(tmp_path, members):
    """The build account may send anything, not only what a real tree packs to."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        for m in members:
            tar.addfile(m)
    packed.seek(0)
    with pytest.raises(updater.Refused):
        updater.unpack(packed, tmp_path / "in")
    assert not (tmp_path / "out").exists() and not Path("/tmp/aa-out").exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="access control lists and flags of macOS")
def test_a_tree_from_the_build_account_keeps_no_hidden_permission(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "f").write_text("x")
    for p in (root, root / "f"):
        subprocess.run(["/bin/chmod", "+a", "nobody allow write", p], check=True)
        os.chflags(p, stat.UF_IMMUTABLE)
    out = taken_over(root, tmp_path / "out")
    assert "allow" not in subprocess.run(["/bin/ls", "-lea", out], capture_output=True, text=True, check=True).stdout
    assert not (out / "f").stat().st_flags
    updater.discard(root)
    assert not root.exists()


def test_the_inbox_is_read_as_data(tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    secret = tmp_path / "secret.json"
    secret.write_text('{"kind": "check"}')
    (inbox / "1.json").symlink_to(secret)
    (inbox / "2.json").write_text("not json")
    (inbox / "3.json").write_text("[" * 9000)
    (inbox / "4.json").write_text('{"kind": "check"}' + " " * updater.MAX_REQUEST)
    os.mkfifo(inbox / "5.json")
    (inbox / "7/deep").mkdir(parents=True)
    (inbox / "7/deep/f").write_text("")
    (inbox / "6.json").write_text('{"kind": "check", "n": 6}')
    assert updater.take_requests(inbox) == [{"kind": "check", "n": 6}]
    assert not list(inbox.iterdir()) and secret.exists()


def archive(files: dict[str, bytes], commit: str = B) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": commit}) as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(f"o-r-bbbbbbb/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


class Machine:
    """The computer, without one: remembers what it was told to do."""

    def __init__(self, tmp: Path, answers: dict, alive=lambda name: True):
        self.prefix, self.answers, self.alive = tmp / "opt", answers, alive
        (self.prefix / "updater").mkdir(parents=True)
        (self.prefix / "updater/updater.py").write_bytes(b"old updater")
        self.on, self.did, self.updater, self.here = "first", [], None, True

    def fetch(self, path, *, limit=0):
        for start, answer in self.answers.items():
            if path.startswith(start):
                if isinstance(answer, Exception):
                    raise answer
                return answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        raise updater.Refused("curl failed: 404")

    def clear_build(self): pass
    def stay_awake(self): pass
    def current(self): return self.on
    def make(self, data, name): self.did.append(("make", name))

    def switch(self, name, *, back=False):
        self.did.append(("switch", name))
        if name == getattr(self, "missing", None):
            raise OSError("no space left")
        self.on = name

    def restart(self): self.did.append(("restart",))
    def reached(self): return self.here
    def mend_extension(self): self.did.append(("mend",))
    def healthy(self, reached=False): return self.alive(self.on) and (self.reached() or not reached)
    def keep(self, names): self.kept = names
    def replace_updater(self, code): self.updater = code


@pytest.fixture
def computer(tmp_path, phone):
    state = tmp_path / "state"
    for d in ("inbox", "outbox", "staged"):
        (state / d).mkdir(parents=True)
    (state / "state.json").write_text(json.dumps({"installed": {"commit": A, "name": "first", "at": 1}}))

    def build(files=None, *, compare=None, commit=B, alive=lambda name: True, clock=lambda: NOW):
        data = archive({"scripts/updater.py": b"old updater", "compat.json": b'{"min_phone_build": 20}', **(files or {})}, commit)
        m = Machine(tmp_path / os.urandom(4).hex(), {
            "commits/main": {"sha": B}, f"compare/{A}...": compare or {"status": "ahead", "total_commits": 1, "commits": [{"sha": B, "commit": {"message": "x\ny"}}]},
            "tarball/": data, f"commits/{B}/check-runs": {"check_runs": [{"conclusion": None}]},
        }, alive)
        return updater.Updater(config(phone, state=str(state)), m, clock)

    build.state = state
    return build


def status(state: Path) -> dict:
    return json.loads((state / "outbox/status.json").read_text())


def approve(u, phone, **over) -> dict:
    o = u.s["offer"] or {"commit": B, "digest": "", "updater_changes": False}
    return {"kind": "apply", **signed(phone, from_commit=u.s["installed"]["commit"], to_commit=o["commit"], digest=o["digest"],
                                      updater_changes=o["updater_changes"], id=os.urandom(12).hex(), **over)}


def test_looking_installs_nothing(computer, phone):
    u = computer()
    u.handle({"kind": "check"})
    o = status(computer.state)["offer"]
    assert (o["commit"], o["checks"], o["min_phone_build"], o["updater_changes"], o["commits"][0]["title"]) == (B, "running", 20, False, "x")
    assert u.m.did == []
    u.handle(approve(u, phone))
    assert u.m.did == [("make", B[:12]), ("switch", B[:12]), ("restart",)] and u.m.updater is None
    s = status(computer.state)
    assert s["installed"]["commit"] == B and s["previous"]["commit"] == A and s["last"]["ok"] and s["offer"] is None


@pytest.mark.parametrize("how", ["behind", "diverged", "identical", None])
def test_only_what_builds_on_the_installed_version_is_offered(computer, how):
    u = computer(compare={"status": how})
    u.handle({"kind": "check"})
    s = status(computer.state)
    assert s["offer"] is None and "does not build on" in s["error"]


def test_a_download_of_another_commit_is_not_offered(computer):
    u = computer(commit=C)
    u.handle({"kind": "check"})
    assert status(computer.state)["offer"] is None


def test_a_version_that_does_not_answer_is_taken_back(computer, phone):
    u = computer({"scripts/updater.py": b"new updater"}, alive=lambda name: name == "first")
    u.handle({"kind": "check"})
    u.handle(approve(u, phone))
    assert u.m.on == "first" and [d for d in u.m.did if d[0] == "switch"] == [("switch", B[:12]), ("switch", "first")]
    s = status(computer.state)
    assert not s["last"]["ok"] and s["installed"]["commit"] == A
    assert u.m.updater is None  # and the updater that took it back stays


@pytest.mark.parametrize("switched", [True, False])
def test_a_power_cut_half_way(computer, phone, switched):
    u = computer()
    u.s["pending"] = {"before": u.s["installed"], "after": {"commit": B, "name": B[:12], "at": 2}, "action": "install", "parts": {}}
    u.save("installing")
    v = computer()
    v.m.on = B[:12] if switched else "first"
    v.recover()
    s = status(computer.state)
    assert s["phase"] == "idle" and s["installed"]["commit"] == (B if switched else A) and s["last"]["ok"] is switched


def test_an_update_cut_off_while_it_was_built(computer, phone):
    u = computer()
    u.handle({"kind": "check"})
    u.save("installing")
    v = computer()
    v.recover()
    s = status(computer.state)
    assert s["phase"] == "idle" and "Approve it again" in s["last"]["detail"] and v.m.kept == {"first"}
    v.handle(approve(v, phone))
    assert status(computer.state)["last"]["ok"]


def test_the_phone_never_sees_a_half_told_success(computer, phone):
    """It stops looking at the first "idle": by then the offer is gone and the new updater in place."""
    u = computer({"scripts/updater.py": b"new updater"})
    seen = []
    u.m.keep = lambda names: seen.append(status(computer.state))
    u.m.replace_updater = lambda code: seen.append(status(computer.state))
    u.handle({"kind": "check"})
    u.handle(approve(u, phone))
    assert [(s["phase"], s["offer"]) for s in seen] == [("installing", None)] * 2 and status(computer.state)["phase"] == "idle"


def test_cut_off_before_the_new_updater_is_in(computer, phone):
    u = computer({"scripts/updater.py": b"new updater"})
    u.handle({"kind": "check"})
    u.m.replace_updater = lambda code: (_ for _ in ()).throw(KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        u.handle(approve(u, phone))
    v = computer()
    v.m.on = B[:12]
    v.recover()
    s = status(computer.state)
    assert v.m.updater == b"new updater" and s["phase"] == "idle" and s["last"]["ok"] and s["installed"]["commit"] == B
    assert not list((computer.state / "staged").iterdir())


def test_a_full_disk_does_not_stop_the_broker_over_and_over(computer, monkeypatch):
    u = computer()
    u.s["pending"] = {"before": u.s["installed"], "after": {"commit": B, "name": B[:12], "at": 2}, "action": "install", "parts": {}}
    u.save("installing")
    v = computer()
    monkeypatch.setattr(updater, "write_file", lambda *a, **k: (_ for _ in ()).throw(OSError("no space left")))
    with pytest.raises(OSError):
        v.recover()
    assert v.m.did == []


def test_a_write_that_fails_after_the_change_over_is_not_called_not_installed(computer, phone, monkeypatch):
    u = computer()
    u.handle({"kind": "check"})
    write = updater.write_file
    u.m.healthy = lambda reached=False: monkeypatch.setattr(updater, "write_file", lambda *a, **k: (_ for _ in ()).throw(OSError("full"))) or True
    with pytest.raises(OSError):
        u.handle(approve(u, phone))
    monkeypatch.setattr(updater, "write_file", write)
    v = computer()  # as the system starts it again
    v.m.on = B[:12]
    v.recover()
    s = status(computer.state)
    assert s["last"]["ok"] and s["installed"]["commit"] == B and s["phase"] == "idle"


def test_a_clock_that_is_set_right_does_not_end_the_wait(monkeypatch, tmp_path):
    m = updater.Machine({"prefix": str(tmp_path), "state": str(tmp_path), "port": 1})
    monkeypatch.setattr(updater, "answer", lambda *a: {})
    monkeypatch.setattr(updater.time, "sleep", lambda s: None)
    wall, ticks = iter(range(0, 10**9, 10**5)), iter(range(10**6))
    monkeypatch.setattr(updater.time, "time", lambda: next(wall))
    monkeypatch.setattr(updater.time, "monotonic", lambda: next(ticks))
    assert m.healthy()


def test_recovery_always_ends_ready(computer, monkeypatch):
    u = computer()
    u.s["pending"] = {"nonsense": 1}
    u.save("installing")
    v = computer()
    monkeypatch.setattr(v.m, "restart", lambda: 1 / 0)
    v.recover()
    assert status(computer.state)["phase"] == "idle" and v.s["pending"] is None


def test_a_version_that_cuts_the_phone_off_is_taken_back(computer, phone):
    u = computer()
    u.m.reached = lambda: u.m.on == "first"  # it answers here, but no longer takes the phone's calls
    u.handle({"kind": "check"})
    u.handle(approve(u, phone))
    assert u.m.on == "first" and not status(computer.state)["last"]["ok"]


def test_where_no_relay_was_reached_before_none_is_asked_for(computer, phone):
    u = computer()
    u.m.here = False
    u.handle({"kind": "check"})
    u.handle(approve(u, phone))
    assert status(computer.state)["last"]["ok"]


def test_a_change_over_that_fails_leaves_the_old_one(computer, phone):
    u = computer()
    u.handle({"kind": "check"})
    u.m.missing = B[:12]
    u.handle(approve(u, phone))
    s = status(computer.state)
    assert u.m.on == "first" and not s["last"]["ok"] and s["installed"]["commit"] == A and "nothing changed" in s["last"]["detail"]


def test_when_going_back_fails_too_it_says_what_runs(computer, phone):
    u = computer(alive=lambda name: False)
    u.handle({"kind": "check"})
    u.m.missing = "first"
    u.handle(approve(u, phone))
    s = status(computer.state)
    assert s["installed"]["commit"] == B and s["previous"]["commit"] == A and not s["last"]["ok"] and s["phase"] == "idle"


def test_a_published_version_that_vanished_is_not_taken_for_a_local_one(computer):
    gone = updater.Refused("curl failed: 404")
    u = computer(compare=gone)
    u.handle({"kind": "check"})
    assert status(computer.state)["offer"]["ancestry"] == "unknown"  # never seen on GitHub: put together here
    computer().handle({"kind": "check"})  # now GitHub knew it
    u = computer(compare=gone)
    u.handle({"kind": "check"})
    assert status(computer.state)["offer"] is None and "no longer knows" in status(computer.state)["error"]


def test_a_start_with_nothing_to_do_keeps_the_last_answer(computer):
    u = computer()
    u.handle({"kind": "nonsense"})
    said = status(computer.state)["error"]
    computer().recover()
    assert said and status(computer.state)["error"] == said


def test_a_new_updater_has_to_be_agreed_to(computer, phone):
    u = computer({"scripts/updater.py": b"new updater"})
    u.handle({"kind": "check"})
    wrong = approve(u, phone)
    wrong = {"kind": "apply", **signed(phone, **{**{k: v for k, v in wrong["approval"].items() if k != "device_id"}, "updater_changes": False})}
    u.handle(wrong)
    assert "updater itself" in status(computer.state)["error"] and u.m.did == []
    u.handle(approve(u, phone))
    assert u.m.updater == b"new updater"


def test_going_back_is_one_step_and_named(computer, phone):
    u = computer()
    u.handle({"kind": "check"})
    u.handle(approve(u, phone))
    back = {"action": "rollback", "from_commit": B, "to_commit": A, "digest": "", "updater_changes": False}
    u.handle({"kind": "apply", **signed(phone, **{**back, "to_commit": C}, id="x" * 20)})
    assert u.m.on == B[:12]
    u.handle({"kind": "apply", **signed(phone, **back, id="y" * 20)})
    assert u.m.on == "first" and u.s["previous"] is None


def test_the_link_is_turned_back_even_if_nothing_else_works(tmp_path, monkeypatch):
    m = updater.Machine({"prefix": str(tmp_path), "state": str(tmp_path)})
    for v in ("one", "two"):
        ext = tmp_path / f"versions/{v}/venv/lib/python3.12/site-packages/agent_auth/chrome_extension"
        ext.mkdir(parents=True)
        (ext / "manifest.json").write_text('{"version": "0.1.0"}')
        (tmp_path / f"versions/{v}/venv/bin").mkdir()
        (tmp_path / f"versions/{v}/venv/bin/agent-auth").write_text("")
    m.switch("two")
    place = tmp_path / "chrome-extension"
    with monkeypatch.context() as broken:
        broken.setattr(updater, "place_extension", lambda *a: 1 / 0)
        m.switch("one", back=True)
    assert m.current() == "one" and updates.extension_version(place).endswith("(two)")
    m.mend_extension()  # at the updater's next start
    assert updates.extension_version(place).endswith("(one)")


def test_the_extension_folder_stays_and_says_its_version(tmp_path):
    venv = tmp_path / "versions/v1/venv"
    ext = venv / "lib/python3.12/site-packages/agent_auth/chrome_extension"
    ext.mkdir(parents=True)
    (ext / "manifest.json").write_text('{"version": "0.1.0"}')
    (ext / "gone.js").write_text("")
    updater.place_extension(venv, tmp_path, "v1")
    (ext / "gone.js").unlink()
    updater.place_extension(venv, tmp_path, "v2")
    place = tmp_path / "chrome-extension"
    assert updates.extension_version(place) == "0.1.0 (v2)" and not (place / "gone.js").exists()
    assert "version_name" not in json.loads((ext / "manifest.json").read_text())
    (ext / "again").symlink_to(ext)
    with pytest.raises(updater.Refused, match="links"):
        updater.place_extension(venv, tmp_path, "v3")
    assert updates.extension_version(place) == "0.1.0 (v2)"


# -- the broker's side


@pytest.fixture
def set_up(rig, tmp_path, monkeypatch, phone):  # noqa: F811
    broker, api, app = rig
    app.open_session(api)
    etc, state = tmp_path / "etc", tmp_path / "upd"
    for d in (etc, state / "inbox", state / "outbox"):
        d.mkdir(parents=True)
    monkeypatch.setattr(separate, "CONFIG_DIR", etc)
    monkeypatch.setattr(separate, "_trusted", lambda p: True)
    monkeypatch.setattr("agent_auth.HOME", tmp_path / "home")
    prefix = tmp_path / "opt"
    (prefix / "updater").mkdir(parents=True)
    (prefix / "updater/updater.py").write_bytes((REPO / "scripts/updater.py").read_bytes())
    settings = config(phone, state=str(state), broker_id=broker.broker_id, prefix=str(prefix), python=sys.executable)
    (etc / "update.json").write_text(json.dumps(settings))
    return broker, api, app, state


def ask(api, app: App, op: str, args=None, write=False) -> dict:
    broker_pub = signing.public_key_b64u(api.broker.key)
    return app.read(api.dispatch(app.call(op, args, session=not write).model_dump(mode="json"), "relay"), broker_pub)


def test_without_the_setup_the_phone_gets_its_code(rig, monkeypatch, tmp_path, phone):  # noqa: F811
    _, api, app = rig
    monkeypatch.setattr(separate, "CONFIG_DIR", tmp_path / "none")
    app.open_session(api)
    out = ask(api, app, "updates.status")["data"]
    assert out == {"set_up": False, "possible": False, "your_code": updates.key_code(phone.public_key)}
    assert ask(api, app, "updates.check")["error"]["code"] == "not_set_up"


def test_the_broker_only_carries(set_up, phone):
    broker, api, app, state = set_up
    (state / "outbox/status.json").write_text(json.dumps({"phase": "idle", "repo": "someone/else", "installed": {"commit": A, "at": 1}}))
    out = ask(api, app, "updates.status")["data"]
    assert out["you_may"] and out["repo"] == "TOOPRICEYY/agent-auth" and out["waiting"] is False
    assert ask(api, app, "updates.check")["ok"] and ask(api, app, "updates.check")["ok"]
    assert len(list((state / "inbox").iterdir())) == 1  # asked twice, left once
    for f in (state / "inbox").iterdir():
        f.unlink()
    # Cut off while installing: asking again is what starts the updater.
    (state / "outbox/status.json").write_text(json.dumps({"phase": "installing", "installed": {"commit": A, "at": 1}}))
    assert ask(api, app, "updates.check")["ok"]
    (left,) = (state / "inbox").iterdir()
    left.unlink()
    good = signed(phone, broker_id=broker.broker_id)
    assert ask(api, app, "updates.approve", good)["error"]["code"] == "needs_presence"  # a read session does not do
    assert ask(api, app, "updates.approve", {**good, "sig": VECTOR["sig"]}, write=True)["error"]["code"] == "bad_signature"
    assert not list((state / "inbox").iterdir())
    assert ask(api, app, "updates.approve", good, write=True)["ok"]
    (left,) = (state / "inbox").iterdir()
    assert json.loads(left.read_text()) == {"kind": "apply", **good}
    assert ask(api, app, "updates.status")["data"]["waiting"] is True


def test_another_phone_of_yours_may_look_but_not_update(set_up, phone):
    from conftest import add_approver

    broker, api, _, state = set_up
    second = Phone("dev_second", "Old phone")
    add_approver(broker.devices, phone, second)
    # Taken off the updater's list after it was signed for: that signature does not count any more.
    settings = json.loads((separate.CONFIG_DIR / "update.json").read_text())
    (separate.CONFIG_DIR / "update.json").write_text(json.dumps({**settings, "removed": [{"public_key": second.public_key, "at": 2**40}]}))
    app = App(second, broker.broker_id)
    app.open_session(api)
    assert ask(api, app, "updates.status")["data"]["you_may"] is False
    out = ask(api, app, "updates.approve", signed(second, broker_id=broker.broker_id), write=True)
    assert out["error"]["code"] == "not_allowed" and not list((state / "inbox").iterdir())


def vouch(by: Phone, new: Phone, at: int = NOW, **over) -> dict:
    e = {"v": 1, "kind": "approver_endorsement", "device_id": new.device_id, "name": new.name, "public_key": new.public_key,
         "enc_public_key": new.enc_public_key, "device_kind": "phone", "machine_id": "", "endorser_id": by.device_id, "endorsed_at": at, **over}
    return {"endorsement": e, "sig": signing.sign(by.key, e)}


def listed(u) -> set[str]:
    return {a["public_key"] for a in u.c["approvers"]}


def test_a_phone_that_another_one_signed_for_may_update(computer, phone, monkeypatch):
    u, state = computer(), computer.state
    m = u.m
    written = []
    m.write_config = written.append
    second, third = Phone("dev_2", "New\x1b[2J phone"), Phone("dev_3")
    before = status(state) if (state / "outbox/status.json").exists() else None
    u.handle({"kind": "phones", "add": [vouch(phone, second), vouch(second, third)]})
    assert listed(u) == {phone.public_key, second.public_key, third.public_key} and written[-1] is u.c and "\x1b" not in u.c["approvers"][1]["name"]
    assert (status(state) if (state / "outbox/status.json").exists() else None) == before  # what the phone was told about updates stays
    updater.check_approval(u.c, signed(third), now=NOW, used={})
    # Removed: neither the same signature nor an older one brings it back, a new one does.
    u.handle({"kind": "phones", "gone": [second.public_key, 5, "dev_unknown"]})
    assert listed(u) == {phone.public_key, third.public_key}
    u.handle({"kind": "phones", "add": [vouch(phone, second)]})
    assert second.public_key not in listed(u)
    u.handle({"kind": "phones", "add": [vouch(phone, second, NOW + 60)]})
    assert second.public_key in listed(u) and not u.c["removed"]
    # A removal counts also when it is read before the phone was on the list, and is never forgotten to make room.
    fourth = Phone("dev_4")
    u.handle({"kind": "phones", "gone": [fourth.public_key]})
    u.handle({"kind": "phones", "add": [vouch(phone, fourth), vouch(phone, fourth, NOW + 500)]})
    assert fourth.public_key not in listed(u)
    u.c["removed"] += [{"public_key": str(i), "at": 1} for i in range(updater.MAX_REMOVED)]
    u.handle({"kind": "phones", "gone": [phone.public_key]})
    assert fourth.public_key in {r["public_key"] for r in u.c["removed"]} and phone.public_key not in listed(u)
    u.handle({"kind": "phones", "add": [vouch(second, Phone("dev_5"))]})
    assert listed(u) == {third.public_key, second.public_key}


@pytest.mark.parametrize("how", ["stranger", "altered", "itself", "mac", "admin", "no_signature", "junk", "not_a_key", "one_too_many"])
def test_the_broker_cannot_add_a_phone(computer, phone, how):
    u = computer()
    m = u.m
    m.write_config = lambda c: pytest.fail("the list was changed")
    mine = Phone("dev_mine")
    good = vouch(phone, mine)
    given = {
        "stranger": vouch(mine, Phone("dev_x")),
        "altered": {**vouch(phone, Phone("dev_mine")), "endorsement": good["endorsement"]},
        "itself": vouch(mine, mine),
        "mac": vouch(phone, mine, device_kind="mac"),
        "admin": vouch(phone, mine, kind="admin_call"),
        "no_signature": {"endorsement": good["endorsement"]},
        "junk": [[]],
        "not_a_key": vouch(phone, mine, public_key="AAAA"),
        "one_too_many": good,
    }[how]
    if how == "stranger":  # with the name of the phone that may
        given["endorsement"]["endorser_id"] = phone.device_id
    if how == "one_too_many":
        u.c["approvers"] += [{"device_id": f"d{i}", "name": "", "public_key": "x"} for i in range(updater.MAX_PHONES - 1)]
    u.handle({"kind": "phones", "add": [given], "gone": "dev_vector"})
    u.handle({"kind": "phones", "add": given})


def test_the_broker_hands_over_phones_another_one_signed_for(set_up, phone):
    from conftest import add_approver

    broker, api, app, state = set_up
    second, third, stray = Phone("dev_second"), Phone("dev_third"), Phone("dev_stray")
    add_approver(broker.devices, phone, second)
    add_approver(broker.devices, second, third)
    broker.devices.add("dev_stray", "x", stray.public_key, stray.enc_public_key)  # paired, and nobody signed for it
    assert updates.tell_phones(broker.devices)
    (left,) = (state / "inbox").iterdir()
    request = json.loads(left.read_text())
    assert [g["endorsement"]["device_id"] for g in request["add"]] == ["dev_second", "dev_third"] and request["gone"] == []
    # The updater agrees with every one of them.
    c = json.loads((separate.CONFIG_DIR / "update.json").read_text())
    for given in request["add"]:
        c = updater.with_phone(c, updater.vouched_for(c, given, NOW + 10**9))
    (separate.CONFIG_DIR / "update.json").write_text(json.dumps(c))
    left.unlink()
    assert not updates.tell_phones(broker.devices)
    other = App(third, broker.broker_id)
    other.open_session(api)
    out = ask(api, other, "updates.status")["data"]
    assert out["you_may"] and len(out["who_may"]) == 3
    # Unpaired from the phone: the updater hears of it.
    assert ask(api, app, "devices.unpair", {"device_id": "dev_third"}, write=True)["ok"]
    (left,) = (state / "inbox").iterdir()
    assert json.loads(left.read_text()) == {"kind": "phones", "add": [], "gone": [third.public_key]}


def test_only_who_saw_the_code_is_paired_by_the_updater(phone):
    from agent_auth import pairing

    offer = pairing.PairingOffer("https://r.example", "mbx", "tok", "brk", "pub", pairing.new_secret(), "mach")
    secret = pairing.new_secret()
    shown = pairing.PairingOffer.from_uri(updater.own_offer(offer.to_uri(), secret, "brk"))
    assert shown == pairing.PairingOffer("https://r.example", "mbx", "tok", "brk", "pub", secret, "mach")
    for bad in ("", "https://x", "agentauth://pair#", "agentauth://pair#e30", "agentauth://pair#W10"):
        with pytest.raises(updater.Refused):
            updater.own_offer(bad, secret, "brk")
    with pytest.raises(updater.Refused, match="another identity"):
        updater.own_offer(offer.to_uri(), secret, "brk_other")
    device = {"device_id": phone.device_id, "name": "Zoë’s 📱", "public_key": phone.public_key, "enc_public_key": phone.enc_public_key, "kind": "phone", "machine_id": ""}
    good = {**device, "proof": pairing.proof(secret, **device)}
    assert updater.scanned(secret, good) == device
    assert updater.scanned(secret, {**good, "extra": 1}) == device
    for bad in ({**good, "public_key": Phone("x").public_key}, {**device, "proof": pairing.proof(offer.secret, **device)}, {**good, "proof": ""},
                {**good, "name": 5}, {**good, "kind": "mac"}, device, [], None):
        assert updater.scanned(secret, bad) is None


def test_the_code_of_one_phone_replaces_the_others_for_good(tmp_path, phone, monkeypatch):
    lost = Phone("dev_lost")
    (tmp_path / "updater").mkdir()
    (tmp_path / "updater/updater.py").touch()
    (tmp_path / "outbox").mkdir()
    file = tmp_path / "update.json"
    both = [{"device_id": p.device_id, "name": p.name, "public_key": p.public_key} for p in (phone, lost)]
    file.write_text(json.dumps({"broker_id": "brk", "approvers": both}))
    monkeypatch.setattr(updater, "CONFIG", file)
    monkeypatch.setattr(updater, "load_config", lambda: json.loads(file.read_text()))
    me = __import__("pwd").getpwuid(os.getuid()).pw_name

    def enroll(*args):
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"broker_id": said, "phones": both})))
        result = updater.enroll([*args, "--set", f"prefix={tmp_path}", "--set", f"state={tmp_path}", "--set", f"service_user={me}"])
        return {**json.loads(file.read_text()), "result": result}

    said = "brk"
    assert len(enroll()["approvers"]) == 2  # the installer run again
    c = enroll("--code", updates.key_code(phone.public_key))
    assert [a["public_key"] for a in c["approvers"]] == [phone.public_key]
    with pytest.raises(updater.Refused, match="removed"):
        updater.vouched_for(c, vouch(phone, lost), NOW + 10**9)
    assert enroll()["removed"] == c["removed"]
    assert enroll("--code", "AAAA-BBBB-CCCC-DDDD") == {**c, "result": 3}
    assert enroll() == c
    said = "brk_other"  # a broker that claims another identity gets the list emptied, not the removals
    other = enroll()
    assert not other["approvers"] and other["removed"] == c["removed"]
    # Requests from the broker cannot fill the list so that a phone replaced here goes unrecorded.
    said = "brk"
    file.write_text(json.dumps({"broker_id": "brk", "approvers": both, "removed": [{"public_key": str(i), "at": 1} for i in range(updater.MAX_REMOVED)]}))
    assert lost.public_key in {r["public_key"] for r in enroll("--code", updates.key_code(phone.public_key))["removed"]}


BROKER = """#!{python}
import json, sys
sys.path[:0] = {path!r}
from agent_auth import pairing
mac, mine, how = json.loads({devices!r})
print("@offer " + pairing.PairingOffer("https://r", "m", "t", "brk", "p", "none").to_uri(), flush=True)
def ask(d, secret):
    print("@device " + json.dumps(dict(d, proof=pairing.proof(secret, **d))), flush=True)
    return sys.stdin.readline().strip()
assert not ask(mine, pairing.new_secret())  # it does not know the secret yet
got = ask(mac, open({seen!r}).read())  # what the relay brings: a device that did see the code
assert got
if how == "second":
    assert not ask(mine, got)
print("\\x1b[2JiPhone may approve \\u2588")
sys.exit(3 if how == "fails" else 0)
"""


@pytest.mark.parametrize("how, kind, on", [("honest", "phone", True), ("second", "mac", False), ("second", "phone", True), ("fails", "phone", False)])
def test_pairing_with_a_broker_that_was_taken_over(tmp_path, phone, monkeypatch, capsys, how, kind, on):
    """Whatever it says once it has the secret, no phone but the one that saw the code gets on the list."""
    from types import SimpleNamespace

    device = lambda p, k: {"device_id": p.device_id, "name": p.name, "public_key": p.public_key, "enc_public_key": p.enc_public_key, "kind": k, "machine_id": ""}  # noqa: E731
    (tmp_path / "bin").mkdir()
    program = tmp_path / "bin/agent-auth"
    program.write_text(BROKER.format(python=sys.executable, path=[p for p in sys.path if p], devices=json.dumps([device(phone, kind), device(Phone("dev_mine"), "phone"), how]), seen=str(tmp_path / "seen")))
    program.chmod(0o755)
    kept = [{**config(), "broker_id": "brk", "prefix": str(tmp_path), "state": str(tmp_path), "service_user": "x"}]
    monkeypatch.setattr(updater, "load_config", lambda: kept[-1])
    monkeypatch.setattr(updater.Machine, "write_config", lambda self, c: kept.append(c))
    monkeypatch.setattr(updater.Machine, "clear_build", lambda self: None)
    monkeypatch.setattr(updater.Machine, "as_builder", lambda self, args, stdin: b"\xe2\x96\x88\n")
    monkeypatch.setattr(updater.pwd, "getpwnam", lambda n: SimpleNamespace(pw_dir=str(tmp_path), pw_uid=None, pw_gid=None))
    real = subprocess.Popen
    monkeypatch.setattr(updater.subprocess, "Popen", lambda *a, **k: real(*a, **{n: v for n, v in k.items() if n != "extra_groups"}))
    made = updater.secrets.token_bytes
    monkeypatch.setattr(updater.secrets, "token_bytes", lambda n: (lambda b: ((tmp_path / "seen").write_text(updater.base64.urlsafe_b64encode(b).decode().rstrip("=")), b)[1])(made(n)))
    result = updater.pair()
    out = capsys.readouterr().out
    assert result == (3 if how == "fails" else 0) and "broker: ?[2JiPhone may approve \n" in out, out
    assert [a["public_key"] for a in kept[-1]["approvers"]] == [VECTOR["public_key"], *([phone.public_key] if on else [])]
    assert ("may approve updates of this computer" in out) is on


def test_what_the_brokers_account_calls_a_phone_cannot_write_on_the_terminal():
    assert updater.printable("Gabriel’s iPhone") == "Gabriel’s iPhone"
    assert not {"\x1b", "\n", "\r", "\u202e"} & set(updater.printable("\x1b[2J\x1b]52;c;AAAA\x07ok\r\nrun this\u202e"))
