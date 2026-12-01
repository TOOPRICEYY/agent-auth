"""Broker side of the relay's admin channel: take calls, dispatch, post results.

Runs as a background task in the daemon while a relay is configured. Every
check is in AdminAPI.dispatch; this only moves envelopes.
"""

from __future__ import annotations

import asyncio
import logging

import httpx

from agent_auth.admin_api.core import AdminAPI, AdminError

log = logging.getLogger("agent_auth.admin")


async def serve(api: AdminAPI, base_url: str, mailbox_id: str, broker_token: str, *, client: httpx.AsyncClient | None = None, once: bool = False) -> None:
    http = client or httpx.AsyncClient(
        base_url=base_url.rstrip("/"), headers={"Authorization": f"Bearer {broker_token}"}, timeout=40.0,
        trust_env=False,  # the relay token must not travel through a proxy named by an environment variable
    )
    backoff = 1.0
    while True:
        try:
            r = await http.get(f"/v1/mailboxes/{mailbox_id}/admin", params={"wait": 0 if once else 25})
            if r.status_code == 404:
                # A relay from before the admin channel. Check again later rather than spin.
                await asyncio.sleep(300)
                continue
            if r.status_code == 200:
                for item in r.json().get("calls", []):
                    try:
                        # Handlers touch files only; run off the event loop so a slow disk does not stall sign-ins.
                        result = await asyncio.to_thread(api.dispatch, item["envelope"], "relay")
                    except AdminError as e:
                        log.info("admin call dropped: %s", e.code)
                        continue
                    await http.post(f"/v1/mailboxes/{mailbox_id}/admin/{item['id']}/result", json={"envelope": result})
            elif r.status_code != 204:
                r.raise_for_status()
            backoff = 1.0
        except (httpx.HTTPError, ValueError) as e:
            log.warning("admin channel: %s", type(e).__name__)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60.0)
        if once:
            return
