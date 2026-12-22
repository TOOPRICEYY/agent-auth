// Catches the page's passkey question (navigator.credentials.get) for one
// request of the agent's. Runs in the page's own world, where that function
// lives, and only in a document the background script marked: either directly
// (armPasskey in page.js), or, for a page that asks while it is still loading,
// through a mark in the tab's sessionStorage before the page is loaded again.
// Everywhere else this file does nothing. settlePasskey takes the hook away.
//
// Nothing secret passes through here: the page's question goes out (a
// challenge it chose) and a signature good for that question comes back.
(() => {
  const K = Symbol.for("agent-auth.passkey");
  const ARMED = Symbol.for("agent-auth.passkey.armed");
  let armed = window[ARMED] === true;
  try {
    armed ||= sessionStorage.getItem("agent-auth.passkey") === "1";
    // Good for one document: a window this page opens starts with a copy of its storage.
    if (armed) sessionStorage.removeItem("agent-auth.passkey");
  } catch {
    // a document without storage (sandboxed) was never marked that way
  }
  if (!armed || window[K] || !navigator.credentials?.get) return;
  const original = navigator.credentials.get;
  // Pages look before they ask, and on a computer with no Touch ID the honest
  // answer hides the passkey button. For this one request there is one: the phone.
  const P = window.PublicKeyCredential;
  const asked = ["isConditionalMediationAvailable", "isUserVerifyingPlatformAuthenticatorAvailable"].filter((n) => P && Object.hasOwn(P, n));
  const own = Object.fromEntries(asked.map((n) => [n, P[n]]));
  const state = {
    ask: null,
    settle: null,
    restore() {
      navigator.credentials.get = original;
      for (const n of asked) P[n] = own[n];
    },
  };
  window[K] = state;
  for (const n of asked) P[n] = async () => true;
  const b64u = (data) => {
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  navigator.credentials.get = function (options) {
    const pk = options?.publicKey;
    // A question already on its way to the phone keeps its place; one nobody has taken yet gives way to a newer one.
    if (!pk || state.ask?.taken) return original.call(navigator.credentials, options);
    if (options.signal?.aborted) return Promise.reject(options.signal.reason);
    return new Promise((resolve, reject) => {
      let ask;
      try {
        ask = {
          challenge: b64u(pk.challenge),
          rpId: String(pk.rpId || location.hostname),
          allow: (pk.allowCredentials || []).map((c) => b64u(c.id)),
          taken: false,
        };
      } catch {
        return reject(new DOMException("The request could not be read.", "NotSupportedError"));
      }
      state.ask = ask;
      state.settle = {
        resolve,
        refuse() {
          // One the page only had standing by (autofill) goes on standing by, with the browser's own passkeys.
          if (options.mediation === "conditional") original.call(navigator.credentials, options).then(resolve, reject);
          else reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"));
        },
      };
      options.signal?.addEventListener("abort", () => {
        reject(options.signal.reason ?? new DOMException("Aborted", "AbortError"));
        // Pages drop the standing-by question before asking outright: make room for that one. One already
        // on its way to the phone keeps its place, but there is nobody left to give the answer to.
        if (state.ask !== ask) return;
        state.settle = null;
        if (!ask.taken) state.ask = null;
      });
    });
  };
})();
