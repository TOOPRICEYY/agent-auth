"""Answer a page's passkey calls from outside the browser (enclave mode).

Chrome's virtual authenticator, which vault-mode passkeys use, signs inside the
browser and therefore needs the private key. In enclave mode the key is on the
approver and only a finished signature comes back, so the page's request has
to be caught, sent away, and answered later. This module does that over the
DevTools Protocol (CDP), for one page, for the length of one ceremony:

  * `Runtime.addBinding` gives the page a function that sends a message to us.
    Chrome tells us which JavaScript context called it, and we look up that
    context's origin from Chrome's own record, not from anything the page says.
  * A small script replaces `navigator.credentials.get` and `.create` for
    public-key requests. It forwards the options and returns a promise the
    broker settles with `Runtime.evaluate`.
  * On exit both are removed, so later pages see the browser's own WebAuthn.

Why not Chrome's `webAuthenticationProxy` extension API, built for exactly
this? It is real and stable (Chrome 115+, verified in Chromium's source, which
also hands the proxy the caller's true origin), but it needs an extension
loaded into the browser, and branded Chrome no longer loads unpacked
extensions from the command line, which is how the broker starts its browser.
CDP works in every Chromium the broker drives. The extension route is the one
to use for your own everyday Chrome (the companion extension) and is noted as
follow-up work in docs/ARCHITECTURE.md.

What the page sees is an ordinary-looking PublicKeyCredential (it passes
`instanceof`, has `toJSON()`, `getClientExtensionResults()` and, for
registration, `getPublicKey()`), but it is built by script rather than by
Chrome. A site that inspects its own JavaScript environment closely could tell.

What this does not change: the origin a signature is bound to is decided by the
broker from Chrome's context record and then checked again by the approver
against the request it shows. A page can call the forwarding function directly,
but only from its own origin, which gives it nothing navigator.credentials
would not.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

_SHIM = r"""
(() => {
  const NAME = %(name)s;
  const KEY = Symbol.for(NAME);
  if (globalThis[KEY]) return;
  const send = globalThis[NAME];
  try { delete globalThis[NAME]; } catch (e) {}
  if (typeof send !== "function" || !globalThis.navigator || !navigator.credentials) return;
  const pending = new Map();
  let next = 1;
  const view = (src) => src instanceof ArrayBuffer ? new Uint8Array(src)
    : new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
  const b64u = (src) => {
    let s = "";
    for (const b of view(src)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const buf = (t) => {
    const s = atob(t.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((t.length + 3) %% 4));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out.buffer;
  };
  const list = (creds) => (creds || []).map((c) => ({ type: c.type, id: b64u(c.id) }));
  const getOptions = (pk) => ({
    challenge: b64u(pk.challenge), rpId: pk.rpId || "", allowCredentials: list(pk.allowCredentials),
    timeout: pk.timeout || 0, userVerification: pk.userVerification || "preferred",
  });
  const createOptions = (pk) => ({
    challenge: b64u(pk.challenge),
    rp: { id: (pk.rp && pk.rp.id) || "", name: (pk.rp && pk.rp.name) || "" },
    user: { id: b64u(pk.user.id), name: pk.user.name || "", displayName: pk.user.displayName || "" },
    pubKeyCredParams: (pk.pubKeyCredParams || []).map((p) => ({ type: p.type, alg: p.alg })),
    excludeCredentials: list(pk.excludeCredentials), timeout: pk.timeout || 0,
  });
  const make = (proto, fields) => {
    const o = Object.create(proto);
    for (const [k, v] of Object.entries(fields)) Object.defineProperty(o, k, { value: v, enumerable: true });
    return o;
  };
  const credential = (j) => {
    const r = j.response;
    const response = j.kind === "create"
      ? make(AuthenticatorAttestationResponse.prototype, {
          clientDataJSON: buf(r.clientDataJSON), attestationObject: buf(r.attestationObject),
          getTransports: () => ["internal"], getAuthenticatorData: () => buf(r.authenticatorData),
          getPublicKey: () => buf(r.publicKey), getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
        })
      : make(AuthenticatorAssertionResponse.prototype, {
          clientDataJSON: buf(r.clientDataJSON), authenticatorData: buf(r.authenticatorData),
          signature: buf(r.signature), userHandle: r.userHandle ? buf(r.userHandle) : null,
        });
    const out = { id: j.id, rawId: j.rawId, type: "public-key", authenticatorAttachment: "platform",
                  response: r, clientExtensionResults: j.clientExtensionResults };
    return make(PublicKeyCredential.prototype, {
      id: j.id, rawId: buf(j.rawId), type: "public-key", authenticatorAttachment: "platform", response,
      getClientExtensionResults: () => JSON.parse(JSON.stringify(j.clientExtensionResults)),
      toJSON: () => JSON.parse(JSON.stringify(out)),
    });
  };
  const call = (op, options) => new Promise((resolve, reject) => {
    const signal = options.signal;
    if (signal && signal.aborted) { reject(signal.reason); return; }
    let body;
    try { body = op === "get" ? getOptions(options.publicKey) : createOptions(options.publicKey); }
    catch (e) { reject(new TypeError("invalid publicKey options")); return; }
    const id = next++;
    pending.set(id, { resolve, reject });
    if (signal) signal.addEventListener("abort", () => {
      if (pending.delete(id)) { reject(signal.reason); send(JSON.stringify({ id, op: "abort" })); }
    });
    send(JSON.stringify({ id, op, mediation: options.mediation || "", publicKey: body }));
  });
  const creds = navigator.credentials;
  const ownGet = creds.get.bind(creds), ownCreate = creds.create.bind(creds);
  Object.defineProperty(creds, "get", { configurable: true, writable: true,
    value: function get(options) { return options && options.publicKey ? call("get", options) : ownGet(options); } });
  Object.defineProperty(creds, "create", { configurable: true, writable: true,
    value: function create(options) { return options && options.publicKey ? call("create", options) : ownCreate(options); } });
  const PKC = globalThis.PublicKeyCredential;
  const statics = PKC ? ["isUserVerifyingPlatformAuthenticatorAvailable", "isConditionalMediationAvailable"]
    .map((k) => [k, Object.getOwnPropertyDescriptor(PKC, k)]) : [];
  for (const [k] of statics) {
    // Pages often hide their passkey button unless a platform authenticator
    // exists. One does: on the approver.
    Object.defineProperty(PKC, k, { configurable: true, writable: true, value: () => Promise.resolve(true) });
  }
  Object.defineProperty(globalThis, KEY, { configurable: true, value: (id, answer) => {
    if (id === 0) {
      // The ceremony is over: give this document the browser's own WebAuthn back.
      delete creds.get; delete creds.create;
      for (const [k, d] of statics) { if (d) Object.defineProperty(PKC, k, d); else delete PKC[k]; }
      for (const p of pending.values()) p.reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"));
      pending.clear();
      delete globalThis[KEY];
      return true;
    }
    const p = pending.get(id);
    if (!p) return false;
    pending.delete(id);
    if (answer.error) p.reject(new DOMException(answer.error.message, answer.error.name));
    else p.resolve(credential(answer.credential));
    return true;
  } });
})();
"""


@dataclass
class WebAuthnCall:
    """One navigator.credentials.get/create the page made."""

    id: int
    op: str  # "get" | "create"
    origin: str  # from Chrome's record of the calling context, not from the page
    context_id: int
    mediation: str
    options: dict = field(default_factory=dict)


class WebAuthnBridge:
    def __init__(self, page: Any):
        self._page = page
        self._cdp: Any = None
        self._name = "__agentAuthWebAuthn_" + secrets.token_hex(8)
        self._script_id: str | None = None
        self._calls: asyncio.Queue[WebAuthnCall] = asyncio.Queue()
        self._contexts: dict[int, tuple[str, str]] = {}  # context id -> (origin, frame id)
        self._main_frame = ""
        self.aborted: set[int] = set()

    async def __aenter__(self) -> "WebAuthnBridge":
        cdp = self._cdp = await self._page.context.new_cdp_session(self._page)
        cdp.on("Runtime.executionContextCreated", self._on_context)
        cdp.on("Runtime.executionContextDestroyed", lambda p: self._contexts.pop(p["executionContextId"], None))
        cdp.on("Runtime.executionContextsCleared", lambda p: self._contexts.clear())
        cdp.on("Runtime.bindingCalled", self._on_call)
        cdp.on("Page.frameNavigated", self._on_navigated)
        await cdp.send("Page.enable")
        tree = await cdp.send("Page.getFrameTree")
        self._main_frame = tree["frameTree"]["frame"]["id"]
        await cdp.send("Runtime.enable")
        await cdp.send("Runtime.addBinding", {"name": self._name})
        result = await cdp.send(
            "Page.addScriptToEvaluateOnNewDocument",
            {"source": _SHIM % {"name": json.dumps(self._name)}, "runImmediately": True},
        )
        self._script_id = result["identifier"]
        return self

    async def __aexit__(self, *exc) -> None:
        if self._cdp is None:
            return
        try:
            # Settle anything still waiting, so the page is not left hanging.
            while not self._calls.empty():
                call = self._calls.get_nowait()
                await self.reject(call, "NotAllowedError", "The operation either timed out or was not allowed.")
            if self._script_id:
                await self._cdp.send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": self._script_id})
            # The script stays in documents already loaded; switch it off there.
            for context_id, (_, frame) in list(self._contexts.items()):
                if frame == self._main_frame:
                    await self._cdp.send(
                        "Runtime.evaluate",
                        {"expression": f"(globalThis[Symbol.for({json.dumps(self._name)})] || (() => 0))(0)", "contextId": context_id},
                    )
            await self._cdp.send("Runtime.removeBinding", {"name": self._name})
            await self._cdp.detach()
        except Exception:  # the page or browser went away; nothing left to clean
            pass
        finally:
            self._cdp = None

    def _on_navigated(self, params: dict) -> None:
        frame = params.get("frame", {})
        if not frame.get("parentId"):
            self._main_frame = frame.get("id", self._main_frame)

    def _on_context(self, params: dict) -> None:
        context = params["context"]
        aux = context.get("auxData") or {}
        # Only the page's own default world counts: not extensions' isolated
        # worlds, not Playwright's utility world.
        if aux.get("isDefault"):
            self._contexts[context["id"]] = (context.get("origin", ""), aux.get("frameId", ""))

    def _on_call(self, params: dict) -> None:
        if params.get("name") != self._name:
            return
        known = self._contexts.get(params.get("executionContextId", -1))
        if known is None:
            return
        origin, frame = known
        if frame != self._main_frame:
            # A passkey for the account is only ever used by the top-level page,
            # never by an embedded frame from somewhere else.
            return
        try:
            body = json.loads(params["payload"])
            call_id = int(body["id"])
        except (ValueError, KeyError, TypeError):
            return
        if body.get("op") == "abort":
            self.aborted.add(call_id)
            return
        if body.get("op") not in ("get", "create") or not isinstance(body.get("publicKey"), dict):
            return
        self._calls.put_nowait(
            WebAuthnCall(
                id=call_id,
                op=body["op"],
                origin=origin,
                context_id=params["executionContextId"],
                mediation=str(body.get("mediation", "")),
                options=body["publicKey"],
            )
        )

    async def next_call(self, timeout_s: float, op: str) -> WebAuthnCall | None:
        """The next `op` call from the top-level page, or None if none came in time.

        Calls of the other kind are refused straight away: during a sign-in the
        page has no business registering a key, and the reverse.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while True:
            left = deadline - loop.time()
            if left <= 0:
                return None
            try:
                call = await asyncio.wait_for(self._calls.get(), left)
            except asyncio.TimeoutError:
                return None
            if call.id in self.aborted:
                continue  # the page withdrew it before we got to it
            if call.op == op:
                return call
            await self.reject(call, "NotAllowedError", "The operation either timed out or was not allowed.")

    async def resolve(self, call: WebAuthnCall, credential: dict) -> bool:
        return await self._settle(call, {"credential": credential})

    async def reject(self, call: WebAuthnCall, name: str, message: str) -> bool:
        return await self._settle(call, {"error": {"name": name, "message": message}})

    async def _settle(self, call: WebAuthnCall, answer: dict) -> bool:
        if self._cdp is None or call.id in self.aborted:
            return False
        try:
            result = await self._cdp.send(
                "Runtime.evaluate",
                {
                    "expression": f"globalThis[Symbol.for({json.dumps(self._name)})]({call.id}, {json.dumps(answer)})",
                    "contextId": call.context_id,
                    "returnByValue": True,
                },
            )
        except Exception:  # the page navigated away meanwhile
            return False
        return bool(result.get("result", {}).get("value"))
