// The functions that run inside a web page. Each is passed to
// chrome.scripting.executeScript, which sends its source text, so they must
// stand alone: no imports, no variables from outside their own braces.

/** Which frame is this? Asked of every frame before anything secret is sent anywhere. */
export function frameOrigin() {
  return location.origin;
}

/**
 * Everything done to a page's fields, in one function because each injection
 * must carry its own source. Runs only in frames the background script
 * already matched to the approved origin; it checks again here, because a
 * frame can navigate between the two steps.
 *
 * `step` is one of:
 *
 *   "look"  what is on the page: is there a password field, a name field, a
 *           place for a code, and could it be sent on at once? Yes/no answers
 *           only; no field's value is read out. Asked before the phone is
 *           rung, so a request that could not be carried out costs no
 *           approval, and again afterwards, to say how it went.
 *   "fill"  put `what` ({ username, password, code }) into the fields it
 *           belongs in. Returns { filled, submitted, refused? }.
 *
 * `how.submit` is for a fill the agent asked for. The agent can read the page,
 * so the less time a password sits in it the better: it is sent on in the
 * same step, by pressing the page's own sign-in button or submitting the
 * form. Where there is neither, a password is not filled at all (`refused`
 * says so), and one the page did not take is wiped after LEFTOVER_MS.
 *
 * Fields are looked for inside web components too (their shadow trees, closed
 * ones included, which Chrome lets an extension see).
 */
export function onPage(origin, step, what = {}, how = {}) {
  if (location.origin !== origin) return null;
  const LEFTOVER_MS = 6000;
  const BUTTON_MS = 1500; // how long a greyed-out button gets to notice the fields are full
  const SETTLE_MS = 350; // how long a page gets to send a finished code by itself
  const ROW_MS = 2500; // the same for a row of one-digit boxes, which nearly always does

  // -- finding things

  const inside = (el) => globalThis.chrome?.dom?.openOrClosedShadowRoot?.(el) ?? el.shadowRoot;
  /** Every element below `root` in reading order, shadow trees included. */
  const below = (root, out = []) => {
    for (const el of root.children ?? []) {
      out.push(el);
      const shadow = el instanceof HTMLElement ? inside(el) : null;
      if (shadow) below(shadow, out);
      below(el, out);
    }
    return out;
  };
  const up = (node) => node.parentElement ?? node.getRootNode()?.host ?? null;
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    // Off the page's top or left edge is where trap fields live.
    return box.width > 0 && box.height > 0 && box.right + scrollX > 0 && box.bottom + scrollY > 0 && style.visibility !== "hidden" && style.display !== "none";
  };
  const everything = below(document);
  const inputs = everything.filter((el) => el instanceof HTMLInputElement && !el.disabled && !el.readOnly && el.getAttribute("aria-hidden") !== "true" && shown(el));
  const texty = (el) => ["text", "email", "tel", ""].includes(el.getAttribute("type")?.toLowerCase() ?? "");
  const numeric = (el) => texty(el) || el.type === "number";
  const hint = (el) =>
    [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label"), ...[...(el.labels ?? [])].map((l) => l.textContent)].join(" ").toLowerCase();
  const OTHER = /search|query|newsletter|subscri|coupon|promo|gift|referral|invite|postal|post.?code|\bzip\b|country|area.?code/;
  const says = (el) =>
    (el.innerText?.trim() || el.value || el.getAttribute("aria-label") || el.title || el.getRootNode().host?.innerText || "").replace(/\s+/g, " ").trim();

  // -- the button that sends a sign-in on

  const SIGN_IN = /\b(sign|log)[\s-]?(me\s)?(in|on)\b|anmelden|einloggen|connexion|se connecter|iniciar sesi|acceder|entrar|accedi|inloggen/i;
  const ONWARD = /^(continue|next|submit|verify|confirm|go|enter|proceed|unlock|authenticate|weiter|suivant|continuer|siguiente|continuar|avanti|volgende)\b/i;
  const NOT_THIS =
    /show|hide|forg[eo]t|reset|trouble|sign[\s-]?up|regist|create|join|subscri|search|google|apple|facebook|microsoft|github|twitter|linkedin|amazon|\bsso\b|single sign|passkey|security key|qr|cancel|back|resend|send|help|another|different|other|\bsms\b|text me|e-?mail me|menu|close/i;
  const isButton = (el) => el.matches("button, input[type=submit], input[type=button], input[type=image], [role=button]") && shown(el);
  const worth = (el) => {
    const text = says(el);
    if (NOT_THIS.test(text)) return 0;
    return (SIGN_IN.test(text) ? 4 : ONWARD.test(text) ? 3 : 0) + (el.type === "submit" || el.type === "image" ? 1 : 0);
  };
  const best = (buttons) => buttons.reduce((a, b) => (worth(b) > (a ? worth(a) : 0) ? b : a), null);
  /**
   * The part of the page a field belongs to, and the button that sends it on:
   * its form; or, with no form, the smallest part around it with a button
   * that reads like one. { root, form, button } with button possibly null.
   */
  const around = (field) => {
    if (field.form) return { root: field.form, form: field.form, button: best([...below(field.form), ...field.form.elements].filter(isButton)) };
    for (let root = up(field); root && root !== document.documentElement; root = up(root)) {
      const shadow = inside(root);
      const button = best([...(shadow ? below(shadow) : []), ...below(root)].filter(isButton));
      if (button) return { root, form: null, button };
    }
    return { root: document.body, form: null, button: null };
  };
  const within = (root) => {
    const shadow = root instanceof HTMLElement ? inside(root) : null;
    const set = new Set([...(shadow ? below(shadow) : []), ...below(root), ...(root.elements ?? [])]);
    return inputs.filter((el) => set.has(el));
  };

  // -- which field is which

  const oneTime = (el) => /one-time-code/.test(el.autocomplete);
  const isPassword = (el) => el.type === "password" && !oneTime(el) && el.maxLength !== 1;
  /** The sign-in password field: of several, not a sign-up or change-password form's. */
  const passwords = inputs.filter(isPassword).map((el) => {
    const place = around(el);
    const many = within(place.root).filter(isPassword).length > 1;
    const points = (/current-password/.test(el.autocomplete) ? 4 : 0) - (/new-password/.test(el.autocomplete) ? 1 : 0) - (many ? 3 : 0) + (place.button && SIGN_IN.test(says(place.button)) ? 2 : 0);
    return { el, place, points, many };
  });
  const chosen = passwords.reduce((a, b) => (a && a.points >= b.points ? a : b), null);
  const password = chosen?.el;
  // Two empty password boxes together and neither says it wants the current one: that is not signing in.
  const signUp = Boolean(chosen && chosen.many && !/current-password/.test(password.autocomplete));

  const name = (() => {
    const near = password ? within(chosen.place.root) : inputs;
    const candidates = near.filter((el) => texty(el) && !oneTime(el) && el.maxLength !== 1 && !OTHER.test(hint(el)));
    const before = password ? candidates.filter((el) => inputs.indexOf(el) < inputs.indexOf(password)) : candidates;
    const el =
      candidates.find((c) => /\b(username|email)\b/.test(c.autocomplete)) ??
      before.findLast((c) => /user|email|login|account|ident/.test(hint(c))) ??
      before.at(-1);
    if (!el) return null;
    const place = around(el);
    const label = place.button ? says(place.button) : "";
    const heading = everything.find((e) => /^H[12]$/.test(e.tagName) && shown(e))?.innerText ?? "";
    const signing = /\busername\b/.test(el.autocomplete) || SIGN_IN.test(`${label} ${heading} ${document.title}`) || /\/(log|sign)[-_]?(in|on)\b/i.test(location.pathname);
    // Is this a sign-in's first step, and not just any box on any page?
    const sure = Boolean(place.button || (place.form && !best([...below(place.form)].filter(isButton)))) && (signing || (/user|email|login|account|ident/.test(hint(el)) && ONWARD.test(label)));
    return { el, place, sure, signing: sure && signing };
  })();

  /** Where a one-time code goes: one field, or a row of one-character boxes. */
  const codeAt = (length) => {
    const namely = (el) => /user|email|login|account|ident/.test(hint(el)) || OTHER.test(hint(el));
    // The first box of a row may be longer, so that a phone's keyboard can paste the whole code into it.
    const boxes = inputs.filter((el) => numeric(el) || el.type === "password");
    for (let i = 0; i < boxes.length; i += 1) {
      let n = 1;
      while (boxes[i + n]?.maxLength === 1) n += 1;
      if (n >= 4 && n <= 10 && (boxes[i].maxLength === 1 || oneTime(boxes[i])) && (length === undefined || n === length)) return boxes.slice(i, i + n);
    }
    // A field that says it wants a one-time code. Failing that, and only on a
    // page with no password field (so not the sign-in form itself): the box
    // the cursor is in, or the page's only box. Never one that reads as a
    // name or e-mail address: a code typed there would be shown in the clear
    // and sent to the site as something else.
    const marked =
      inputs.find(oneTime) ??
      inputs.find((el) => (numeric(el) || el.type === "password") && !namely(el) && /otp|one.?time|totp|2fa|mfa|verif|token|passcode|auth.*code|code/.test(hint(el)));
    const loose = inputs.filter((el) => numeric(el) && !namely(el) && el.maxLength !== 1);
    let active = document.activeElement;
    while (active && active instanceof HTMLElement && inside(active)?.activeElement) active = inside(active).activeElement;
    const guessed = password ? undefined : loose.includes(active) ? active : loose.length === 1 ? loose[0] : undefined;
    const field = marked ?? guessed;
    return field ? [field] : null;
  };

  // What an earlier fill in this same document left to report. Kept in the
  // extension's own world, which the page cannot see.
  const MINE = Symbol.for("agent-auth.sent");

  if (step === "look") {
    const code = codeAt();
    const sent = globalThis[MINE];
    return {
      inputs: inputs.length,
      password: Boolean(password) && !signUp,
      signUp,
      canSend: Boolean(password && (chosen.place.form || chosen.place.button)),
      name: Boolean(name?.sure),
      signIn: (Boolean(password) && !signUp) || Boolean(name?.signing),
      code: Boolean(code),
      codeSure: Boolean(code && (code.length > 1 || oneTime(code[0]) || /otp|one.?time|totp|2fa|mfa|verif|passcode|code/.test(hint(code[0])))),
      text: document.body?.innerText.trim().length ?? 0,
      sent: sent ? { ...sent } : null,
    };
  }

  // -- filling

  // Through the prototype's setter, then the events a person's typing would
  // cause: frameworks that track the value themselves otherwise put the old
  // one back.
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  const put = (el, value) => {
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };
  const filled = [];
  let send = null; // { field, place }: what to send on
  let left = false; // the page has already sent it on by itself
  const leaving = () => (left = true);

  if (what.password !== undefined && password) {
    if (how.submit && signUp) return { filled: [], refused: "sign_up" };
    if (how.submit && !chosen.place.form && !chosen.place.button) return { filled: [], refused: "no_way_on" };
    // The name is still to be given and there is no field for it: unless the page already says who is
    // signing in, that field was missed, and the password alone would count as a failed login.
    if (how.submit && what.username && !name && !document.body.innerText.toLowerCase().includes(what.username.toLowerCase())) return { filled: [], refused: "no_name" };
  }
  // On a page with no password box, the agent's request puts the name only where a sign-in plainly starts.
  if (what.username && name && (password ? what.password !== undefined : !how.submit || name.sure)) {
    put(name.el, what.username);
    filled.push("username");
    if (!password) send = { field: name.el, place: name.place };
  }
  if (what.password !== undefined && password) {
    put(password, what.password); // last, so the cursor is where the person will want it
    filled.push("password");
    send = { field: password, place: chosen.place };
  }
  if (what.code !== undefined) {
    const at = codeAt(what.code.length) ?? codeAt();
    if (at) {
      if (how.submit) {
        // Before typing: such pages send the code on in the very event of its last digit.
        at[0].form?.addEventListener("submit", leaving, { once: true });
        globalThis.navigation?.addEventListener("navigate", leaving, { once: true });
      }
      if (at.length > 1 && at.length === what.code.length) at.forEach((el, i) => put(el, what.code[i]));
      else put(at[0], what.code);
      filled.push("code");
      send ??= { field: at.at(-1), place: around(at.at(-1)), code: true, row: at.length > 1 };
    }
  }
  if (!how.submit || !send) return { filled, submitted: false };

  // -- sending it on, after this function has returned, so its answer gets back before the page starts to leave

  const { field, place, code, row } = send;
  if (!place.form && !place.button) return { filled, submitted: false };
  const report = (globalThis[MINE] = { how: "waiting", wiped: false });
  const began = Date.now();
  const go = () => {
    if (left || !field.isConnected || (code && (!field.value || !shown(field)))) return void (report.how = "by itself");
    const { button, form } = place;
    const asleep = button && (button.disabled || button.getAttribute("aria-disabled") === "true");
    if (asleep && Date.now() - began < BUTTON_MS) return void setTimeout(go, 50);
    if (button && !asleep) button.click();
    else if (form && !asleep) form.requestSubmit(); // as pressing Enter in the field would: the page's own checks run
    else return void (report.how = "blocked");
    report.how = "sent";
  };
  setTimeout(go, row ? ROW_MS : code ? SETTLE_MS : 0);
  if (filled.includes("password")) {
    setTimeout(() => {
      if (!password.isConnected || password.value === "") return;
      put(password, "");
      report.wiped = true;
    }, LEFTOVER_MS);
  }
  return { filled, submitted: true };
}

/** Put a handed-over session's stored values in place, for sites that keep the session there and not in a cookie. */
export function putStorage(origin, items) {
  if (location.origin !== origin) return 0;
  let set = 0;
  for (const [key, value] of items) {
    try {
      localStorage.setItem(key, value);
      set += 1;
    } catch {
      break; // full, or switched off
    }
  }
  return set;
}

// -- a passkey for the agent, answered by the broker ----------------------------------
//
// These run in the page's own JavaScript world ("MAIN"), because that is
// where navigator.credentials.get lives. Anything there is the page's to see
// and change, and nothing secret passes through: the page's question goes
// out (a challenge it chose), and an assertion comes back that is good for
// this site and that challenge only. The private key stays in the broker.

/**
 * Let the hook (passkey_hook.js) act in this document, or, with `reload`, in
 * the next one this tab loads from this site. The mark is what keeps the hook
 * out of every other tab: sessionStorage belongs to one tab and one site.
 */
export function armPasskey(origin, reload) {
  if (location.origin !== origin) return false;
  if (reload) sessionStorage.setItem("agent-auth.passkey", "1");
  else window[Symbol.for("agent-auth.passkey.armed")] = true;
  return true;
}

/** Take the mark away again. */
export function disarmPasskey() {
  try {
    sessionStorage.removeItem("agent-auth.passkey");
  } catch {
    // no storage here: nothing was marked
  }
}

/** The page's passkey question, if it has asked one. Handed out once. */
export function takePasskeyAsk() {
  const state = window[Symbol.for("agent-auth.passkey")];
  if (!state?.ask || state.ask.taken) return null;
  state.ask.taken = true;
  const { challenge, rpId, allow } = state.ask;
  return { challenge, rpId, allow };
}

/** Give the page its answer (an assertion), or a refusal, and take the hook away. */
export function settlePasskey(answer) {
  const K = Symbol.for("agent-auth.passkey");
  const state = window[K];
  if (!state) return false;
  state.restore();
  delete window[K];
  if (!state.settle) return false;
  if (!answer) {
    state.settle.refuse();
    return true;
  }
  const buf = (s) => {
    const t = s.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(t + "===".slice((t.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
  };
  const response = {
    clientDataJSON: buf(answer.clientDataJSON),
    authenticatorData: buf(answer.authenticatorData),
    signature: buf(answer.signature),
    userHandle: answer.userHandle ? buf(answer.userHandle) : null,
  };
  const credential = {
    id: answer.id,
    rawId: buf(answer.id),
    type: "public-key",
    authenticatorAttachment: "cross-platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id: answer.id,
      rawId: answer.id,
      type: "public-key",
      authenticatorAttachment: "cross-platform",
      response: {
        clientDataJSON: answer.clientDataJSON,
        authenticatorData: answer.authenticatorData,
        signature: answer.signature,
        userHandle: answer.userHandle || null,
      },
      clientExtensionResults: {},
    }),
  };
  // So that `instanceof PublicKeyCredential` checks in the page pass. The own
  // properties above are what is read; the prototypes' getters never run.
  if (typeof AuthenticatorAssertionResponse === "function") Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype);
  if (typeof PublicKeyCredential === "function") Object.setPrototypeOf(credential, PublicKeyCredential.prototype);
  state.settle.resolve(credential);
  return true;
}

/** Press the page's "sign in with a passkey" button, as the broker does in its own browser. Never a register button. */
export function pressPasskeyButton(origin, recipe) {
  if (location.origin !== origin) return false;
  const pattern = recipe
    ? new RegExp(`^\\s*${recipe.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*$`, "i")
    : /(sign in|log in|continue) with (a |your )?(passkey|security key)|use (a |your )?passkey|^\s*authenticate\s*$/i;
  const target = [...document.querySelectorAll("button, a, [role=button], input[type=submit], input[type=button]")].find((el) => {
    const box = el.getBoundingClientRect();
    const text = (el.innerText || el.value || el.getAttribute("aria-label") || "").trim();
    return box.width > 0 && box.height > 0 && !el.disabled && pattern.test(text);
  });
  target?.click();
  return Boolean(target);
}
