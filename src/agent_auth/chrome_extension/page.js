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
 *   "text"  press the next thing on the way to having the site text a code.
 *           Asked only after the owner chose that on the phone.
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
  const AUTO_MS = 4000; // the same for the kinds of code field that nearly always do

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
    if (!(box.width > 0 && box.height > 0 && box.right + scrollX > 0 && box.bottom + scrollY > 0) || style.visibility === "hidden" || style.display === "none") return false;
    // Folded away or see-through: a later step's field that is already in the page.
    for (let p = up(el); p; p = up(p)) {
      const s = getComputedStyle(p);
      if (s.opacity === "0" || (s.overflow !== "visible" && p.getBoundingClientRect().height === 0 && s.display !== "contents")) return false;
    }
    return true;
  };
  const everything = below(document);
  const inputs = everything.filter((el) => el instanceof HTMLInputElement && !el.disabled && !el.readOnly && el.getAttribute("aria-hidden") !== "true" && shown(el));
  const texty = (el) => ["text", "email", "tel"].includes(el.type);
  const numeric = (el) => texty(el) || el.type === "number";
  const hint = (el) =>
    [el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute("aria-label"), ...[...(el.labels ?? [])].map((l) => l.textContent)].join(" ").toLowerCase();
  const OTHER = /search|query|newsletter|subscri|coupon|promo|discount|voucher|tracking|gift|referral|invite|postal|post.?code|\bzip\b|country|area.?code/;
  const named = (el) => (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).map((id) => (id && el.getRootNode().getElementById?.(id)?.textContent) || "").join(" ").trim();
  const says = (el) =>
    (el.innerText?.trim() || el.value || el.getAttribute("aria-label") || named(el) || el.title || el.getRootNode().host?.innerText || "").replace(/\s+/g, " ").trim();

  // -- the button that sends a sign-in on

  const SIGN_IN = /\b(sign|log)[\s-]?(me\s)?(in|on)\b|anmelden|einloggen|connexion|se connecter|iniciar sesi|acceder|entrar|accedi|inloggen/i;
  const ONWARD = /^(continue|next|submit|verify|confirm|go|enter|proceed|unlock|authenticate|weiter|suivant|continuer|siguiente|continuar|avanti|volgende)\b/i;
  const NOT_THIS =
    /show|hide|toggle|reveal|visib|clear|forg[eo]t|reset|trouble|sign[\s-]?up|regist|create|join|subscri|search|\b(with|using|via|mit|avec|con)\b.*(google|apple|facebook|microsoft|github|twitter|linkedin|amazon|okta)|^(google|apple|facebook|microsoft|github|twitter|x|linkedin|amazon)$|\bsso\b|single sign|passkey|security key|\bqr\b|cancel|\bback\b|resend|send|help|another|different|other|\bsms\b|text me|e-?mail me|menu|close|save|update/i;
  const SIGN_UP = /sign[\s-]?up|regist|create|join|subscri/i;
  const isButton = (el) => el.matches("button, input[type=submit], input[type=button], input[type=image], [role=button]") && shown(el);
  const worth = (el) => {
    const text = says(el);
    if (NOT_THIS.test(text)) return 0;
    return (SIGN_IN.test(text) ? 4 : ONWARD.test(text) ? 3 : 0) + (el.type === "submit" || el.type === "image" ? 1 : 0);
  };
  const best = (buttons, least = 1) => buttons.reduce((a, b) => (worth(b) >= least && worth(b) > (a ? worth(a) : 0) ? b : a), null);
  const isLink = (el) => el.matches("a, [role=link]") && shown(el) && SIGN_IN.test(says(el)) && !NOT_THIS.test(says(el));
  /**
   * The part of the page a field belongs to, and the button that sends it on:
   * its form; or, with no form, the smallest part around it with a button
   * that reads like one. { root, form, button } with button possibly null.
   */
  const around = (field) => {
    const form = field.form;
    if (form) {
      const own = [...below(form), ...form.elements].filter(isButton);
      const button = best(own);
      // Some forms have their button outside them, as dialogs do. Not where the form has one of its own that says otherwise.
      if (button || own.some((b) => b.type === "submit")) return { root: form, form, button, others: own };
    }
    // Outside a form a button has to say what it does: an unlabelled one is as likely the eye that shows the password.
    for (const pick of [(els) => best(els.filter(isButton), 3), (els) => els.find(isLink) ?? null]) {
      for (let root = up(form ?? field); root && root !== document.documentElement; root = up(root)) {
        const shadow = inside(root);
        const all = [...(shadow ? below(shadow) : []), ...below(root)];
        const button = pick(all);
        if (button) return { root: form ?? root, form, button, others: all.filter(isButton) };
      }
    }
    return { root: form ?? document.body, form, button: null, others: [] };
  };
  const within = (root) => {
    const shadow = root instanceof HTMLElement ? inside(root) : null;
    const set = new Set([...(shadow ? below(shadow) : []), ...below(root), ...(root.elements ?? [])]);
    return inputs.filter((el) => set.has(el));
  };

  // -- which field is which

  const oneTime = (el) => /one-time-code/.test(el.autocomplete);
  const isPassword = (el) => el.type === "password" && !oneTime(el) && el.maxLength !== 1 && !/otp|one.?time|totp|2fa|mfa/.test(hint(el));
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
  // Nor is one whose only way on is "Create account".
  const signUp = Boolean(
    chosen &&
      !/current-password/.test(password.autocomplete) &&
      (chosen.many || (!(chosen.place.button && worth(chosen.place.button) >= 3) && chosen.place.others.some((b) => SIGN_UP.test(says(b))))),
  );
  const CODE = /otp|one.?time|totp|2fa|mfa|verif|passcode|\botc\b|(security|auth\w*|login|sign.?in|access|\d.?digit|six.?digit) ?.?code/;
  const codeLike = (el) => oneTime(el) || (!/user|e-?mail|account/.test(hint(el)) && (CODE.test(hint(el)) || [el.placeholder, el.getAttribute("aria-label")].some((t) => /^(enter )?(the |your )?code$/i.test(t?.trim() ?? ""))));

  const ID = /user|email|login|account|ident/;
  const name = (() => {
    const able = (el) => texty(el) && !codeLike(el) && el.maxLength !== 1 && !OTHER.test(hint(el));
    if (password) {
      // In the password's own form, or, with no form, the nearest part of the page around it that has one.
      const pick = (root) => {
        const candidates = within(root).filter(able);
        const before = candidates.filter((el) => inputs.indexOf(el) < inputs.indexOf(password));
        return candidates.find((c) => /\b(username|email)\b/.test(c.autocomplete)) ?? before.findLast((c) => ID.test(hint(c))) ?? before.at(-1);
      };
      let el = pick(chosen.place.root);
      if (!chosen.place.form) for (let root = up(chosen.place.root); !el && root && root !== document.documentElement; root = up(root)) el = pick(root);
      return el ? { el, place: chosen.place, sure: true } : null;
    }
    // No password box: is one of these a sign-in's first step, and not just any box on any page? Its button
    // has to say so, and the more plainly the less the field says about itself.
    const heading = everything.find((e) => /^H[12]$/.test(e.tagName) && shown(e))?.innerText ?? "";
    const about = SIGN_IN.test(`${heading} ${document.title}`) || /\/(log|sign)[-_]?(in|on)\b/i.test(location.pathname);
    const rated = inputs.filter(able).map((el) => {
      const place = around(el);
      const label = place.button && worth(place.button) >= 3 ? says(place.button) : "";
      const silent = !place.button && place.form && !place.others.length;
      const own = /\busername\b/.test(el.autocomplete) ? 3 : ID.test(hint(el)) ? 2 : 0;
      const way = SIGN_IN.test(label) ? 3 : /^(submit|go|enter|confirm|verify)\b/i.test(label) || silent ? (about ? 1 : 0) : label ? 1 + (about ? 1 : 0) : 0;
      return { el, place, points: way && own ? own + way : 0 };
    });
    const top = rated.reduce((x, y) => (y.points > (x?.points ?? 0) ? y : x), null);
    if (top) return { ...top, sure: top.points >= 3 };
    const loose = inputs.filter(able);
    const el = loose.find((c) => /\b(username|email)\b/.test(c.autocomplete)) ?? loose.findLast((c) => ID.test(hint(c))) ?? loose.at(-1);
    return el ? { el, place: around(el), sure: false } : null;
  })();

  /**
   * A row of boxes for one digit each, or null. (auth/detect.py has the same for the broker's own browser.)
   *
   * Boxes that say they take one character are one. Boxes that do not say it are when they are small,
   * all of one size and on one line. The first may be longer, so that a phone's keyboard can paste the whole
   * code into it, and the later ones may be switched off until it is their turn.
   */
  const digitBoxes = (length) => {
    const boxes = everything.filter(
      (el) => el instanceof HTMLInputElement && !el.readOnly && el.getAttribute("aria-hidden") !== "true" && (numeric(el) || el.type === "password") && shown(el),
    );
    const small = (el) => el.maxLength < 0 && el.getBoundingClientRect().width <= 110;
    const alike = (a, b) => {
      const p = a.getBoundingClientRect(), q = b.getBoundingClientRect();
      return Math.abs(p.width - q.width) <= 2 && Math.abs(p.top - q.top) <= 2;
    };
    const next = (a, b) => b && (b.maxLength === 1 || (small(b) && alike(a, b)));
    for (let i = 0; i < boxes.length; i += 1) {
      const first = boxes[i];
      if (first.disabled || !(first.maxLength === 1 || small(first) || oneTime(first))) continue;
      let n = 1;
      while (next(boxes[i + n - 1], boxes[i + n])) n += 1;
      if (n >= 4 && n <= 10 && (length === undefined || n === length)) return boxes.slice(i, i + n);
    }
    return null;
  };
  /** Where a one-time code goes: one field, or a row of one-digit boxes. */
  const codeAt = (length) => {
    const namely = (el) => (ID.test(hint(el)) && !codeLike(el)) || OTHER.test(hint(el));
    const row = digitBoxes(length);
    if (row) return row;
    // A field that says it wants a one-time code. Failing that, and only on a
    // page with no password field (so not the sign-in form itself): the box
    // the cursor is in, or the page's only box. Never one that reads as a
    // name or e-mail address: a code typed there would be shown in the clear
    // and sent to the site as something else.
    const marked =
      inputs.find(oneTime) ??
      inputs.find((el) => (numeric(el) || (el.type === "password" && el !== password)) && !namely(el) && codeLike(el)) ??
      inputs.find((el) => numeric(el) && !namely(el) && /token|code/.test(hint(el)));
    const loose = inputs.filter((el) => numeric(el) && !namely(el) && el.maxLength !== 1);
    let active = document.activeElement;
    while (active && active instanceof HTMLElement && inside(active)?.activeElement) active = inside(active).activeElement;
    const guessed = password ? undefined : loose.includes(active) ? active : loose.length === 1 ? loose[0] : undefined;
    const field = marked ?? guessed;
    return field ? [field] : null;
  };
  /** Does this really ask for a code, by its own label or else by what the page says around it? */
  const asksForCode = (at) =>
    (at.length > 1 && at.slice(1).every((el) => el.maxLength === 1)) ||
    codeLike(at[0]) ||
    /authenticator|verification code|security code|two.?(factor|step)|2.?step|2fa|one.?time (code|pass)|\d.?digit code|enter (the|your) code/i.test(document.body?.innerText ?? "");

  // -- having the site text a code

  const TEXT = /^(text|sms)( message)?$|\b(text|sms)\b.*(\b(me|messages?|codes?|send|get|phone|mobile|number|verif\w+)\b|[*•·xX.…-]{2,}\W*\d{2,4}\b)|\b(send|get|receive|use|via|by)\b.*\b(text|sms)\b/i;
  const WAYS = /\b(other|another|different|more|alternat\w+)\b.*\b(ways?|options?|methods?)\b|\b(can.?t|cannot|don.?t|do not)\b.*\b(use|access|have)\b.*\b(app|authenticator|device|code)\b/i;
  const SEND = /^(send|continue|next|get|request|agree|text)\b/i;
  const NEVER = /\bsize\b|resend|again|didn.?t|not receive|\b(terms|policy|privacy|rates|learn|help|cancel|back|whatsapp|unsubscribe|opt.?out|stop|remove|delete|add|change|edit|update|trust)\b|e-?mail|\bcall\b|voice/i;
  const MASKED = /[*•·xX…]{2,}[^\da-z]*(\d{2,4})\b/i;
  const tidy = (text) => (text ?? "").replace(/\s+/g, " ").trim();
  const isRadio = (el) => el.matches("input[type=radio], [role=radio]");
  const picked = (el) => el.checked === true || el.getAttribute("aria-checked") === "true";
  const label = (el) => (isRadio(el) ? [...(el.labels ?? [])].map((l) => l.innerText || l.textContent).join("\n").trim() : "");
  /**
   * What a choice is called. For a round button what a screen reader would say, in the same order. A label may hold
   * the whole card, terms and all: then its first line, if that says it is the text.
   */
  const words = (el) => {
    if (!isRadio(el)) return tidy(says(el));
    const first = tidy(label(el).split("\n")[0]);
    return tidy(named(el) || el.getAttribute("aria-label") || (TEXT.test(first) && !NEVER.test(first) ? first : label(el)) || says(el));
  };
  const beside = (el) =>
    tidy((el.getAttribute("aria-describedby") ?? "").split(/\s+/).map((id) => (id && el.getRootNode().getElementById?.(id)?.textContent) || "").join(" ") || el.getAttribute("aria-description") || label(el));
  const can = (el) =>
    el.matches("button, a, summary, input[type=submit], input[type=button], input[type=radio], [role=button], [role=link], [role=radio], [role=option], [role=menuitem], [role=tab]") &&
    // A radio is often drawn by something else, and is itself too small to be seen.
    (isRadio(el) || shown(el)) && !el.disabled && el.getAttribute("aria-disabled") !== "true" &&
    // Only what stays on this site.
    !(el instanceof HTMLAnchorElement && /^https?:/.test(el.href) && new URL(el.href).origin !== origin);
  const choicesHere = () => everything
    .filter(can)
    .map((el) => ({ el, text: words(el) }))
    .filter(({ text }) => text && text.length <= 160 && !NEVER.test(text));
  /** Does something on the page put the question itself: how do you want the code? Then a plain "Text to my phone" answers it. */
  const asksHow = () => everything.some((el) => {
    if (!el.matches("h1, h2, h3, h4, h5, h6, legend, label, p, span, div, [role=heading]")) return false;
    const text = tidy(el.textContent);
    return text.length <= 140 && /\b(code|identity|it.?s (really )?you)\b/i.test(text) &&
      /\b(how|where|which)\b.*\b(receive|get|send|sent|deliver\w*|verify|confirm)\b|\b(choose|select|pick)\b.*\b(ways?|methods?|options?|how|where)\b/i.test(text) && shown(el);
  });
  /** Is this the page that asks how to send a code, with a text among the ways? Strict, since a signed-in page may offer texts of its own. */
  const offersText = () =>
    /verif|security code|one.?time|two.?(step|factor)|2.?step|(confirm|prove|make sure) it.?s (really )?you|authenticat/i.test(document.body?.innerText ?? "") &&
    choicesHere().some(({ el, text }) => TEXT.test(text) && (isRadio(el) || MASKED.test(`${text} ${beside(el)}`) || /\b(code|verif\w*)\b/i.test(text) || asksHow()));

  if (step === "text") {
    // At most one press per call. `what.pressed`: what was pressed before. `what.agreed`: the owner has seen what
    // the site says about it, so the press that has it sent may be made. Until then that one is only reported.
    const pressed = new Set(what.pressed);
    const choices = choicesHere();
    const code = codeAt();
    const state = { code: Boolean(code && asksForCode(code)), did: null };
    const press = (el, key) => {
      setTimeout(() => {
        // As a mouse would: some pages act as the button goes down. Then the click itself. After this has returned: it may be a link.
        for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup"]) {
          const Kind = type.startsWith("pointer") ? PointerEvent : MouseEvent;
          el.dispatchEvent(new Kind(type, { bubbles: true, composed: true, cancelable: true, view: window, detail: 1, isPrimary: true, pointerType: "mouse", buttons: type.endsWith("down") ? 1 : 0 }));
        }
        el.click();
      }, 0);
      return { ...state, did: key };
    };
    /** The press that has a text sent. Not before the owner has seen the site's words for it. */
    const send = (el, text, option) => {
      if (what.agreed) return { ...press(el, text), sends: true };
      const short = everything.filter((e) => e instanceof HTMLElement && shown(e) && !e.matches("script, style"));
      const inner = (test, most, fits = () => true) => {
        const found = short.filter((e) => { const t = tidy(e.innerText); return t.length <= most && test.test(t) && fits(e, t); });
        return found.filter((e) => !found.some((o) => o !== e && e.contains(o))).map((e) => tidy(e.innerText));
      };
      const said = [
        ...(option ? [words(option), beside(option)] : []), beside(el),
        // Not what belongs to another way: its button or label, or words about a call or mail.
        ...inner(MASKED, 200, (e, t) => !NEVER.test(t) && !e.closest("button, a, label, [role=button], [role=link], [role=radio], [role=option], [role=menuitem], [role=tab]")),
        ...inner(/\b(consent|agree|rates may apply|by (requesting|continuing|clicking|selecting|tapping))\b/i, 3000),
      ].filter((t) => t && t !== text);
      const once = said.filter((t, i) => !said.some((o, k) => o.includes(t) && (o.length > t.length || k < i)));
      const whole = once.join(" · ");
      return { ...state, offer: { button: text.slice(0, 80), says: whole.length > 500 ? `${whole.slice(0, 480)}… (cut short)` : whole } };
    };

    if (what.sent) {
      // A site may want it confirmed once more. A page that already has a box for the code is past that.
      const more = state.code ? null : choices.find(({ el, text }) => isButton(el) && SEND.test(text) && !pressed.has(text));
      return more ? press(more.el, more.text) : state;
    }
    const texts = choices.filter(({ text }) => TEXT.test(text));
    // Two phone numbers to choose from is a choice for the person.
    const numbers = new Set(texts.map(({ el, text }) => (MASKED.exec(`${text} ${beside(el)}`) ?? [])[1]).filter(Boolean));
    if (numbers.size > 1) return { ...state, several: true, stuck: "several" };
    const radio = texts.find(({ el }) => isRadio(el));
    if (radio && picked(radio.el)) {
      const button = choices.find(({ el, text }) => isButton(el) && SEND.test(text));
      return button ? send(button.el, button.text, radio.el) : { ...state, stuck: "unsendable" };
    }
    if (radio) {
      // Some pages listen on the words beside it and not on the button itself: those first, then the button.
      const same = (el) => tidy(el.innerText) === radio.text;
      const spots = [...everything.filter((el) => el.matches("h1, h2, h3, h4, h5, h6, span, p, div") && shown(el) && same(el)).slice(-1), ...(radio.el.labels ?? []), radio.el];
      const n = spots.findIndex((_, i) => !pressed.has(`choose ${i}`));
      return n < 0 ? { ...state, stuck: "unchosen" } : press(spots[n], `choose ${n}`);
    }
    if (texts.length) return send(texts[0].el, texts[0].text, null);
    const ways = choices.find(({ text }) => WAYS.test(text) && !pressed.has(text));
    return ways ? press(ways.el, ways.text) : state;
  }

  // What an earlier fill in this same document left to report. Kept in the
  // extension's own world, which the page cannot see.
  const MINE = Symbol.for("agent-auth.sent");

  /**
   * Is this an error page and not the page one was after? By what it calls itself or, on a page with little on
   * it, by its headings or the status it came with. Not 404: some sites serve pages that work with that one.
   */
  const broken = () => {
    if (window !== window.top) return false; // a frame that failed says nothing about the page around it
    const ERROR = /\berror page\b|^(error|oops|sorry)( \d{3})?\W*($|[|:–—-])|\bsomething went wrong\b|\ban? (\w+ )?error (has )?occurred\b|\b(internal server|unexpected|unknown) error\b|\baccess denied\b|\b(service|temporarily) unavailable\b/i;
    if (ERROR.test(tidy(document.title))) return true;
    if ((document.body?.innerText.length ?? 0) > 3000) return false;
    const status = performance.getEntriesByType("navigation")[0]?.responseStatus ?? 0;
    return (status >= 400 && status !== 404) || everything.some((el) => /^H[1-3]$/.test(el.tagName) && shown(el) && ERROR.test(tidy(el.innerText)));
  };

  if (step === "look") {
    const code = codeAt();
    const sent = globalThis[MINE];
    return {
      inputs: inputs.length,
      password: Boolean(password) && !signUp,
      signUp,
      canSend: Boolean(password && (chosen.place.form || chosen.place.button)),
      name: Boolean(name?.sure) && !signUp,
      signIn: !signUp && (Boolean(password) || Boolean(name?.sure)),
      code: Boolean(code && asksForCode(code)),
      texts: !code && !password && offersText(),
      broken: broken(),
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
  /** One digit into its box, with all a key press would cause: some pages wait for the key, some read what was typed from the event. */
  const press = (el, digit) => {
    const key = (type) => el.dispatchEvent(new KeyboardEvent(type, { key: digit, code: `Digit${digit}`, bubbles: true, composed: true, cancelable: true }));
    el.focus();
    key("keydown");
    setter.call(el, digit);
    el.dispatchEvent(new InputEvent("input", { data: digit, inputType: "insertText", bubbles: true, composed: true }));
    key("keyup");
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  };
  const filled = [];
  let send = null; // { field, place }: what to send on
  let left = false; // the page has already sent it on by itself
  const leaving = () => (left = true);

  /** Does the page already say who is signing in, in its text or in a field that is locked? */
  const knows = (user) => {
    const u = user.toLowerCase();
    return document.body.innerText.toLowerCase().includes(u) || everything.some((el) => el instanceof HTMLInputElement && el.value.toLowerCase() === u);
  };
  if (what.password !== undefined && password) {
    if (how.submit && signUp) return { filled: [], refused: "sign_up" };
    if (how.submit && !chosen.place.form && !chosen.place.button) return { filled: [], refused: "no_way_on" };
    // The name is still to be given and there is no field for it: unless the page already says who is
    // signing in, that field was missed, and the password alone would count as a failed login.
    if (how.submit && what.username && !name && !knows(what.username)) return { filled: [], refused: "no_name" };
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
    // Sent on at once, a code in the wrong box could end up where others read it.
    if (at && (!how.submit || asksForCode(at))) {
      if (how.submit) {
        // Before typing: such pages send the code on in the very event of its last digit.
        at[0].form?.addEventListener("submit", leaving, { once: true });
        globalThis.navigation?.addEventListener("navigate", leaving, { once: true });
        // "Trust this device", ticked by the site beforehand: agreeing would spare later sign-ins the code, which is
        // for the owner to decide, and nobody has asked them. (auth/code_box.py does the same.)
        const TRUST = /trust|remember|recogni[sz]e|don.?t ask|do not ask|keep me|this (device|browser|computer)/i;
        const ticked = (el) => (el.matches("input[type=checkbox]") ? el.checked : el.matches("[role=checkbox], [role=switch]") && el.getAttribute("aria-checked") === "true");
        for (const el of everything.filter(ticked)) {
          const label = [...(el.labels ?? [])];
          const near = (el.parentElement?.innerText ?? "").length <= 160 ? el.parentElement?.innerText : "";
          if (!TRUST.test([el.name, el.id, el.getAttribute("aria-label"), named(el), ...label.map((l) => l.textContent), near].join(" "))) continue;
          el.click();
          if (ticked(el)) label[0]?.click();
        }
      }
      if (at.length > 1 && at.length === what.code.length) at.forEach((el, i) => press(el, what.code[i]));
      else put(at[0], what.code);
      filled.push("code");
      send ??= { field: at.at(-1), place: around(at.at(-1)), code: true, auto: at.length > 1 || (oneTime(at[0]) && at[0].maxLength === what.code.length) };
    }
  }
  if (!how.submit || !send) return { filled, submitted: false };

  // -- sending it on, after this function has returned, so its answer gets back before the page starts to leave

  const { field, place, code, auto } = send;
  if (!place.form && !place.button) return { filled, submitted: false };
  const report = (globalThis[MINE] = { how: "waiting", wiped: false });
  const wipe = () => {
    if (!filled.includes("password") || !password.isConnected || password.value === "") return;
    put(password, "");
    report.wiped = true;
  };
  const block = (why) => {
    report.how = "blocked";
    report.why = why;
    wipe();
  };
  // A form that says GET puts what is in it into the address, for history and
  // logs to keep. Most such forms never send themselves, their script does;
  // one that would is stopped.
  // (By attribute: a field named "method" hides the form's own property.)
  if (place.form && (place.form.getAttribute("method") ?? "get").toLowerCase() === "get" && filled.includes("password")) {
    addEventListener(
      "submit",
      (e) => {
        if (e.defaultPrevented || e.target !== place.form) return;
        e.preventDefault();
        block("address");
      },
      { once: true },
    );
  }
  const began = Date.now();
  const go = () => {
    if (left || !field.isConnected || (code && (!field.value || !shown(field)))) return void (report.how = "by itself");
    const { button, form } = place;
    const asleep = button && (button.disabled || button.getAttribute("aria-disabled") === "true");
    if (asleep && Date.now() - began < BUTTON_MS) return void setTimeout(go, 50);
    if (!asleep && form && !form.hasAttribute("novalidate") && !HTMLFormElement.prototype.checkValidity.call(form)) return void block("incomplete");
    report.how = "sent"; // first: what the press sets off may say otherwise
    if (button && !asleep) button.click();
    else if (form && !asleep) HTMLFormElement.prototype.requestSubmit.call(form); // as pressing Enter in the field would: the page's own checks run
    else block("asleep");
  };
  setTimeout(go, auto ? AUTO_MS : code ? SETTLE_MS : 0);
  setTimeout(wipe, LEFTOVER_MS);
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
  if (!state.settle) return false; // the page took its question back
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
