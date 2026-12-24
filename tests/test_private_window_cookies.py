"""Chrome keeps cookies without the "Secure" mark from an extension that was granted https:// alone. That is said, with what to press."""

from __future__ import annotations

import pytest

from test_extension_e2e import _SKIP
from test_failures_private_window_hosts import HostsRig

pytestmark = [pytest.mark.browser, pytest.mark.skipif(_SKIP is not None, reason=_SKIP or "")]


def test_cookies_that_chrome_hides_are_named_as_the_reason(tmp_path):
    r = HostsRig.__new__(HostsRig)
    try:
        r.granted = HostsRig.ALL_OF_IT
        r.__init__(tmp_path)
        r.allow(True)
        r.fresh()
        r.site.second_step = False
        r.page.goto(f"{r.site.origin}/login")
        r.ext_page.reload()
        assert r.ext_page.locator("#cookies").is_visible() and "https://*.shop.test" in r.ext_page.inner_text("#granted")
        said = r.answer()
        assert "left no session" in said and "Allow all cookies" in said, said

        # Every site, cookies included, takes in this computer's own pages: said there, and no row of theirs that stops nothing.
        r.ext_page.add_init_script("""chrome.permissions.getAll = async () => ({ origins: ["https://*/*", "http://*/*", "http://localhost/*", "http://127.0.0.1/*"] })""")
        r.ext_page.reload()
        [row] = r.ext_page.locator("#granted li").all_inner_texts()
        assert "http://localhost" in row and "http://127.0.0.1" in row and not r.ext_page.locator("#cookies").is_visible()
    finally:
        r.close()
