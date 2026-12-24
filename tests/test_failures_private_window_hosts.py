"""The sign-in in the extension's Incognito window, for a site that is spread over several hosts and ports.

Real names over https (all of *.shop.test is this computer), since what Chrome lets an extension see goes by the name.
"""

from __future__ import annotations

import json
import secrets
import ssl
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer
from unittest import mock

import pytest

from agent_auth.approvals.models import SignedFillRequest
from failure_rig import Trouble, until
from fakesite import LOGIN
from portal import HOME
from quick import s
from test_extension_e2e import _SKIP
from test_failures_private_window import Rig, known
from test_private_window import PrivateRig

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


class Hosts(Trouble):
    """The site on https://signin.shop.test, and whatever else ends in shop.test, all served from here."""

    def __init__(self, tmp):
        super().__init__()
        cert = [str(tmp / "key.pem"), str(tmp / "cert.pem")]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=shop.test", "-keyout", cert[0], "-out", cert[1]], check=True, capture_output=True)
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tls.load_cert_chain(cert[1], cert[0])
        self._server.socket = self._tls.wrap_socket(self._server.socket, server_side=True, do_handshake_on_connect=False)
        self.origin = f"https://signin.shop.test:{self.port}"
        self._second = ThreadingHTTPServer(("127.0.0.1", 0), self._server.RequestHandlerClass)
        self._second.socket = self._tls.wrap_socket(self._second.socket, server_side=True, do_handshake_on_connect=False)
        self.second_port = self._second.server_address[1]
        threading.Thread(target=self._second.serve_forever, daemon=True).start()

    def close(self):
        self._second.shutdown()
        super().close()


class HostsRig(Rig):
    chrome_args = [*PrivateRig.chrome_args, "--host-resolver-rules=MAP *.shop.test 127.0.0.1", "--ignore-certificate-errors", "--no-proxy-server"]

    def __init__(self, tmp):
        site = Hosts(tmp)
        with mock.patch("failure_rig.Trouble", lambda: site):
            super().__init__(tmp)

    # As the options page grants them: one address at a time, or, typed as "*.shop.test", all of the site.
    ONE_BY_ONE = ["https://signin.shop.test/*", "https://www.shop.test/*"]
    ALL_OF_IT = ["https://*.shop.test/*"]
    EVERY = ["https://*/*"]  # the other button of the options page
    WIDER = [ONE_BY_ONE, ALL_OF_IT, EVERY]
    granted = ONE_BY_ONE

    def allow_sites(self, patterns):
        if patterns != self.granted:
            before, self.granted = self.granted, patterns
            if self.WIDER.index(patterns) > self.WIDER.index(before):
                self.reopen()
            else:  # Chrome keeps what it once granted: all of it from new, with another profile
                self.close()
                tmp = self.tmp.with_name(self.tmp.name + "-again")
                tmp.mkdir()
                HostsRig.__init__(self, tmp)
                self.allow(True)
            self.fresh()
        assert self.ext_page.evaluate("chrome.permissions.contains({ origins: ['https://shop.test/*'] })") is (patterns != self.ONE_BY_ONE)

    def open_chrome(self):
        manifest = json.loads((self._ext / "manifest.json").read_text())
        manifest["host_permissions"] = self.granted
        (self._ext / "manifest.json").write_text(json.dumps(manifest))
        super().open_chrome()


@pytest.fixture(scope="module")
def shared_hosts(tmp_path_factory):
    r = HostsRig.__new__(HostsRig)
    try:
        r.__init__(tmp_path_factory.mktemp("failures-hosts"))
        r.allow(True)
        yield r
    finally:
        r.close()


@pytest.fixture
def hosts(shared_hosts):
    yield shared_hosts.fresh()
    shared_hosts.done()


def test_a_part_of_the_site_is_not_enough_and_it_says_what_is(hosts):
    """Its shared cookies would be out of sight: neither brought over nor removed."""
    hosts.allow_sites(hosts.ONE_BY_ONE)
    said = hosts.answer()
    hosts.ending(said, "*.shop.test", signed_in=False)
    assert hosts.passwords == [] and hosts.private() == []


ENDS = {  # where the sign-in ends, and what the session is
    "another host, a cookie for the whole site": ("www", "; Domain=shop.test"),
    "another host, a cookie of its own": ("www", ""),
    "another host, in its storage": ("www", None),
    "another port": ("port", ""),
    "another port, in its storage": ("port", None),
}


@pytest.mark.parametrize("kind", ENDS)
def test_the_sign_in_ends_on_another_address_of_the_site(hosts, kind):
    where, cookie = ENDS[kind]
    hosts.allow_sites(hosts.ALL_OF_IT)
    end = f"https://signin.shop.test:{hosts.site.second_port}" if where == "port" else f"https://{where}.shop.test:{hosts.site.port}"
    tokens, part = set(), HOME.split("</title>")[1].replace("\n", " ")

    def login(h, form):
        if not known(form):
            return h._send("", 303, Location="/login")
        tokens.add(t := secrets.token_urlsafe(8))
        h._send("", 303, Location=f"{end}/enter?{t}")

    def enter(h):
        t = h.path.split("?")[1]
        if t not in tokens:
            return h._send("<p>Used up</p>", 403)
        tokens.discard(t)  # good once, as such links are
        sid = secrets.token_urlsafe(8)
        hosts.site.full.add(sid)
        if cookie is None:
            return h._send(f"<script>localStorage.setItem('sid', '{sid}'); location.replace('/in')</script>")
        h._send("", 303, Location="/in", Set_Cookie=f"portal={sid}; Path=/; Secure; HttpOnly{cookie}")

    def inside(h):
        if cookie is None:
            return h._send(f"<title>Portal</title><div id=app></div><script>fetch('/ok?' + localStorage.getItem('sid')).then((r) => r.text()).then((t) => {{ document.getElementById('app').innerHTML = t === 'yes' ? {part!r} : {LOGIN!r}; }})</script>")
        h._send(HOME if hosts.is_in(h) else LOGIN)

    hosts.serve({"POST /login": login, "GET /enter": enter, "GET /in": inside, "GET /ok": lambda h: h._send_text("yes" if h.path.split("?")[1] in hosts.site.full else "no")})
    hosts.home_url = f"{end}/in"
    said = hosts.answer()
    hosts.ending(said, signed_in=True)
    assert hosts.page.url.startswith(end)


def whole_site(hosts):
    """Signs in with a cookie for shop.test and all below it, as most sites with several hosts do."""
    def login(h, form):
        sid = secrets.token_urlsafe(8)
        hosts.site.full.add(sid)
        h._send("", 303, Location="/home", Set_Cookie=f"portal={sid}; Path=/; Secure; HttpOnly; Domain=shop.test")

    hosts.serve({"POST /login": login})


def test_a_cookie_for_the_whole_site(hosts, grant="all of the site"):
    hosts.allow_sites(hosts.ALL_OF_IT if grant == "all of the site" else hosts.EVERY)
    whole_site(hosts)
    hosts.ending(hosts.answer(), signed_in=True)


def test_nothing_of_it_is_left_in_another_incognito_window(hosts, grant="all of the site"):
    """Another one opens once the site has taken the password. What it is left with is asked of the site, not of Chrome."""
    hosts.allow_sites(hosts.ALL_OF_IT if grant == "all of the site" else hosts.EVERY)
    whole_site(hosts)
    taken = threading.Event()
    inner = hosts.site.hook

    def slow_home(method, path, h):
        if path == "/home" and hosts.is_in(h) and not taken.is_set():
            taken.set()
            time.sleep(max(2, s(4)))
        return inner(method, path, h)

    hosts.site.hook = slow_home
    hosts.pressed_at = time.time()
    page = hosts.press()
    first = until(lambda: next(iter(hosts.waiting()), None), 40, "the phone")
    seen = set()
    if first["request"].get("kind") != "browser_fill":
        seen.add(hosts.phone_answers_session().request.id)
    hosts.fills(hosts.asked(SignedFillRequest, seen))
    assert taken.wait(20)
    theirs = hosts.ext_page.evaluate("chrome.windows.create({ incognito: true, url: 'about:blank' }).then((w) => w.id)")
    try:
        said = hosts.told(page)
        hosts.write(said)
        time.sleep(s(8))  # it goes on removing for some seconds
        came = []
        hosts.site.hook = lambda method, path, h: (path == "/look" and (came.append(hosts.is_in(h)) or h._send("seen") or True)) or inner(method, path, h)
        hosts.ext_page.evaluate("([w, url]) => chrome.tabs.create({ windowId: w, url })", [theirs, f"{hosts.site.origin}/look"])
        until(lambda: came, 10, "the other window to be at the site")
        assert "Another Incognito window was opened" in said and "closes every Incognito window" in said, said
        assert came == [False], f"the other Incognito window is signed in; said: {said}"
    finally:
        hosts.ext_page.evaluate("(id) => chrome.windows.remove(id)", theirs)


def test_a_cookie_for_the_whole_site_where_every_site_is_allowed(hosts):
    test_a_cookie_for_the_whole_site(hosts, "every site")


def test_nothing_of_it_is_left_where_every_site_is_allowed(hosts):
    test_nothing_of_it_is_left_in_another_incognito_window(hosts, "every site")
