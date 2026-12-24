"""When agent-auth's own browser may say that a page has heard all it is going to hear (auth/detect.py, calls_answered)."""

from __future__ import annotations

import asyncio

import pytest
from playwright.async_api import async_playwright

from agent_auth.auth import settle
from agent_auth.auth.detect import calls_answered
from conftest import chromium_path

pytestmark = [pytest.mark.browser, pytest.mark.skipif(chromium_path() is None, reason="no Chromium available")]
SITE = "https://shop.test"


@pytest.fixture
async def page():
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=chromium_path(), headless=True)
        yield await browser.new_page()
        await browser.close()


async def _opened(page, script, slow=""):
    async def serve(route):
        path = route.request.url.removeprefix(SITE)
        if path == slow:
            await asyncio.sleep(1)
        await route.fulfill(status=200, content_type="text/html" if path == "/" else "text/plain", body=f"<h1>Hello</h1><script>{script}</script>" if path == "/" else "ok")

    settle.watch(page)
    await page.route("**/*", serve)
    await page.goto(f"{SITE}/", wait_until="commit" if slow else "load")
    await page.wait_for_function("window.done")
    return await calls_answered(page)


async def test_addresses_that_answered_are_counted(page):
    assert await _opened(page, "Promise.all([fetch('/a?x=1'), fetch('/b')]).then((all) => Promise.all(all.map((r) => r.text()))).then(() => setTimeout(() => { done = true; }, 50));") == 2
    await page.goto("about:blank")
    assert await calls_answered(page) == 0  # another page, another count


@pytest.mark.parametrize("script", [
    "fetch('/a').then(() => fetch('/a?again')).then(() => { done = true; });",
    "new EventSource('/live'); setTimeout(() => { done = true; }, 100);",
    "for (let n = 0; n < 260; n += 1) new Image().src = `/i${n}`; onload = () => { done = true; };",
])
async def test_no_number_for_a_page_that_can_hear_more(page, script):
    assert await _opened(page, script) is None


async def test_no_number_while_the_page_still_loads(page):
    assert await _opened(page, "new Image().src = '/slow'; done = true;", slow="/slow") is None
