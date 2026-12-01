// The functions that run inside a web page. Each is passed to
// chrome.scripting.executeScript, which sends its source text, so they must
// stand alone: no imports, no variables from outside their own braces.

/** Which frame is this? Asked of every frame before anything secret is sent anywhere. */
export function frameOrigin() {
  return location.origin;
}

/**
 * What is on this frame's page, asked before the phone is rung for a fill the
 * agent started, so a request that could not be carried out safely costs no
 * approval. Returns counts and yes/no only; reads no field's value.
 */
export function probeFrame(origin) {
  if (location.origin !== origin) return null;
  const usable = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && style.display !== "none" && !el.disabled && !el.readOnly;
  };
  const inputs = [...document.querySelectorAll("input")].filter(usable);
  const password = inputs.find((el) => el.type === "password" && !/one-time-code/.test(el.autocomplete));
  return { inputs: inputs.length, password: Boolean(password), passwordInForm: Boolean(password?.form) };
}

/**
 * Put values into this frame's form fields. Runs only in frames the
 * background script already matched to the approved origin; it checks again
 * here, because a frame can navigate between the two steps.
 *
 * `what` may hold { username, password, code }. Returns which were filled.
 *
 * `how.submit` is for a fill the agent asked for. The agent can read the page,
 * so the less time a password sits in it the better: the form holding what
 * was filled is submitted in the same breath, and a password field that is
 * not inside a form (nothing to submit, so it would just sit there) is not
 * filled at all; `refused` then says so.
 */
export function fillFrame(origin, what, how = {}) {
  if (location.origin !== origin) return { filled: [] };
  const usable = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && style.display !== "none" && !el.disabled && !el.readOnly;
  };
  // Through the prototype's setter, then the events a person's typing would
  // cause: frameworks that track the value themselves otherwise put the old
  // one back.
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  const put = (el, value) => {
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(usable);
  const texty = (el) => ["text", "email", "tel", ""].includes(el.getAttribute("type")?.toLowerCase() ?? "");
  const hint = (el) => [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label")].join(" ").toLowerCase();
  const filled = [];

  const password = inputs.find((el) => el.type === "password" && !/one-time-code/.test(el.autocomplete));
  if (how.submit && what.password !== undefined && password && !password.form) return { filled: [], refused: "no_form" };
  let toSubmit = null;
  if (what.password !== undefined && password) {
    put(password, what.password);
    filled.push("password");
    toSubmit = password.form;
  }
  if (what.username) {
    const candidates = inputs.filter((el) => texty(el) && (!password || !password.form || el.form === password.form));
    const before = password
      ? candidates.filter((el) => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING)
      : candidates;
    const user =
      candidates.find((el) => /\b(username|email)\b/.test(el.autocomplete)) ??
      before.findLast((el) => /user|email|login|account|ident/.test(hint(el))) ??
      before.at(-1);
    if (user) {
      put(user, what.username);
      filled.push("username");
      // A username-first sign-in: this form is the one to send on to the password step.
      toSubmit ??= user.form;
      // Leave the cursor where the person will want it next.
      if (password && filled.includes("password")) password.focus();
    }
  }
  if (what.code !== undefined) {
    const numeric = (el) => texty(el) || el.type === "number";
    const namely = (el) => /user|email|login|account|ident|search/.test(hint(el));
    // A field that says it wants a one-time code. Failing that, and only on a
    // page with no password field (so not the sign-in form itself): the box
    // the cursor is in, or the page's only box. Never one that reads as a
    // name or e-mail address: a code typed there would be shown in the clear
    // and sent to the site as something else.
    const marked =
      inputs.find((el) => /one-time-code/.test(el.autocomplete)) ??
      inputs.find((el) => (numeric(el) || el.type === "password") && !namely(el) && /otp|one.?time|totp|2fa|mfa|verif|token|passcode|auth.*code|code/.test(hint(el)));
    const loose = inputs.filter((el) => numeric(el) && !namely(el));
    const active = document.activeElement;
    const guessed = password ? undefined : loose.includes(active) ? active : loose.length === 1 ? loose[0] : undefined;
    const field = marked ?? guessed;
    if (field) {
      put(field, what.code);
      filled.push("code");
      toSubmit ??= field.form;
    }
  }
  let submitted = false;
  if (how.submit && toSubmit) {
    // As pressing Enter in the field would: the page's own checks and its
    // submit handler run. After this function has returned, so its answer
    // gets back before the page starts to leave.
    setTimeout(() => toSubmit.requestSubmit(), 0);
    submitted = true;
  }
  return { filled, submitted };
}
