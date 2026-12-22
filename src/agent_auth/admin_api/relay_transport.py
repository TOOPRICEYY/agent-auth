"""Broker side of the relay's admin channel: take calls, dispatch, post results.

Runs as a background task in the daemon while a relay is configured. Every
check is in AdminAPI.dispatch; this only moves envelopes.
"""

from __future__ import annotations

import asyncio
import logging
from collections import OrderedDict

import httpx

from agent_auth.admin_api.core import AdminAPI, AdminError

log = logging.getLogger("agent_auth.admin")

KEPT_ANSWERS = 32  # answers remembered in case the relay did not get them


async def serve(api: AdminAPI, base_url: str, mailbox_id: str, broker_token: str, *, client: httpx.AsyncClient | None = None, once: bool = False) -> None:
    http = client or httpx.AsyncClient(
        base_url=base_url.rstrip("/"), headers={"Authorization": f"Bearer {broker_token}"}, timeout=40.0,
        trust_env=False,  # the relay token must not travel through a proxy named by an environment variable
    )
    backoff = 1.0
    # Answers by call id. The relay hands a call out again when it has not seen
    # an answer. The call has run by then, and running it again would be
    # refused as a replay: the phone would be told "already used" about a
    # change that was made. So the same answer is sent again instead.
    answers: OrderedDict[str, dict] = OrderedDict()
    while True:
        try:
            r = await http.get(f"/v1/mailboxes/{mailbox_id}/admin", params={"wait": 0 if once else 25})
            if r.status_code == 404:
                # A relay from before the admin channel. Check again later rather than spin.
                await asyncio.sleep(300)
                continue
            if r.status_code == 200:
                for item in r.json().get("calls", []):
                    result = answers.get(item["id"])
                    if result is None:
                        try:
                            # Handlers touch files only; run off the event loop so a slow disk does not stall sign-ins.
                            result = await asyncio.to_thread(api.dispatch, item["envelope"], "relay")
                        except AdminError as e:
                            log.info("admin call dropped: %s", e.code)
                            continue
                        answers[item["id"]] = result
                        while len(answers) > KEPT_ANSWERS:
                            answers.popitem(last=False)
                    path = f"/v1/mailboxes/{mailbox_id}/admin/{item['id']}/result"
                    posted = await http.post(path, json={"envelope": result})
                    if posted.status_code == 413:
                        # The answer is more than the relay carries. Say so, or the
                        # phone waits out its whole timeout and blames the computer.
                        log.warning("admin answer too large for the relay")
                        try:
                            small = api.refuse(item["envelope"], "too_large", "the answer is too large for the relay to carry")
                        except AdminError:
                            continue
                        await http.post(path, json={"envelope": small})
                    elif posted.status_code >= 400 and posted.status_code != 409:  # 409: it had the answer after all
                        log.warning("admin answer refused by the relay: %s", posted.status_code)
            elif r.status_code != 204:
                r.raise_for_status()
            backoff = 1.0
        except (httpx.HTTPError, ValueError) as e:
            log.warning("admin channel: %s", type(e).__name__)
            await asyncio.sleep(backoff)
            # Short: the phone gives a call 40 s, and the relay is usually on this
            # same computer. A minute's backoff made the first call after an
            # outage fail although everything was back.
            backoff = min(backoff * 2, 5.0)
        if once:
            return
