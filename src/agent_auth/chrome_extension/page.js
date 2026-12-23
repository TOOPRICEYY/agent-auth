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
  /** Worked out once per element, for what is read while the page is looked over. */
  const once = (work) => {
    const known = new Map();
    return (el) => (known.has(el) ? known : known.set(el, work(el))).get(el);
  };
  const allBelow = once((root) => [...(root instanceof HTMLElement && inside(root) ? below(inside(root)) : []), ...below(root)]);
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
    if (away(el)) return 0;
    return (SIGN_IN.test(text) ? 4 : ONWARD.test(text) ? 3 : 0) + (el.type === "submit" || el.type === "image" ? 1 : 0);
  };
  /** Does what is in the form go to another address when this button (or the form by itself) sends it? */
  const leaves = (form, button) => {
    const by = /^(submit|image)$/.test(button?.type) ? button.getAttribute("formaction") : null;
    const to = by || form?.getAttribute("action");
    if (!to || !URL.canParse(to, document.baseURI)) return false;
    const { protocol, origin: at } = new URL(to, document.baseURI);
    return /^https?:$/.test(protocol) && at !== origin;
  };
  /** Anyone may write a button into a comment that sends a form elsewhere. */
  const away = (button) => button.hasAttribute("formaction") && leaves(null, button);
  const best = (buttons, least = 1) => buttons.reduce((a, b) => (worth(b) >= least && worth(b) > (a ? worth(a) : 0) ? b : a), null);
  const isLink = (el) => el.matches("a, [role=link]") && shown(el) && SIGN_IN.test(says(el)) && !NOT_THIS.test(says(el));
  /**
   * The part of the page a field belongs to, and the button that sends it on:
   * its form; or, with no form, the smallest part around it with a button
   * that reads like one. { root, form, button } with button possibly null.
   */
  const buttonsIn = once((root) => allBelow(root).filter(isButton));
  const onwardIn = once((root) => best(buttonsIn(root), 3));
  const linkIn = once((root) => allBelow(root).find(isLink) ?? null);
  const around = once((field) => {
    const form = field.form;
    if (form) {
      const own = [...below(form), ...form.elements].filter(isButton);
      // One that sends it elsewhere only if it stands in the form itself, and nothing else there could send it.
      const button = best(own) ?? (own.every((b) => away(b) || NOT_THIS.test(says(b))) ? below(form).find((b) => isButton(b) && away(b) && !NOT_THIS.test(says(b))) ?? null : null);
      // Some forms have their button outside them, as dialogs do. Not where the form has one of its own that says otherwise.
      if (button || own.some((b) => b.type === "submit")) return { root: form, form, button, others: own };
    }
    // Outside a form a button has to say what it does: an unlabelled one is as likely the eye that shows the password.
    for (const pick of [onwardIn, linkIn]) {
      for (let root = up(form ?? field); root && root !== document.documentElement; root = up(root)) {
        const button = pick(root);
        if (button) return { root: form ?? root, form, button, others: buttonsIn(root) };
      }
    }
    return { root: form ?? document.body, form, button: null, others: [] };
  });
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
    const points = (/current-password/.test(el.autocomplete) ? 4 : 0) - (/new-password/.test(el.autocomplete) ? 1 : 0) - (many ? 3 : 0) - (leaves(el.form, place.button) ? 10 : 0) + (place.button && SIGN_IN.test(says(place.button)) ? 2 : 0);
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
  /** What a person reads as the box's name, not what its author called it. */
  const naming = (el) => [el.placeholder, el.getAttribute("aria-label"), named(el), el.title, ...[...(el.labels ?? [])].map((l) => l.textContent)].join(" ").replace(/\s+/g, " ").trim();
  const textOf = once((e) => (e.innerText ?? "").replace(/\s+/g, " ").trim().slice(-600));
  /** What stands before a box, the closest first, up to and with the heading it is under. */
  const before = once((el) => {
    const out = [];
    let length = 0;
    let steps = 0;
    for (let at = el; at && at !== document.body && length < 1200; at = up(at)) {
      for (let e = at.previousElementSibling; e && length < 1200 && (steps += 1) < 200; e = e.previousElementSibling) {
        if (e.matches("script, style, noscript, template, nav, button, a, select") || !shown(e)) continue;
        const text = textOf(e);
        if (text.replace(/[^\p{L}]/gu, "").length > 1) out.push(text), (length += text.length);
        if (/^(H[1-6]|LEGEND)$/.test(e.tagName) || e.querySelector("h1, h2, h3, h4, h5, h6, legend")) return out;
      }
    }
    return out;
  });
  /** What a box is called: by its own label, else by a few words right before it, unless those only tell where a code went. */
  const called = once((el) => {
    const own = naming(el);
    if (/\p{L}{2}/u.test(own)) return own;
    const [close = ""] = before(el);
    return close.length <= 60 && !/\b(sent|texted|never|check|open)\b|[.!]$/i.test(close) ? close : "";
  });
  // "Code" in the languages whose word for it looks alike, and in a few that have their own. Also within a longer word: "Sicherheitscode".
  const A_CODE = /c[oó]d(e|igo|ice)|\bkod\b|passcode|\botp\b|one.?time.?pass|コード|番号を入力|验证码|驗證碼|代码|인증|код/i;
  const CODE_WORDS = new RegExp(`${A_CODE.source}|digits?\\b|token|\\bpin\\b|\\btan\\b|verif|2fa|authenticat`, "i");
  // What is not a code that signs in, though it takes digits or a word: a card's own code, a number to be called on,
  // an answer, a birthday, a postcode, a message.
  const NOT_A_CODE = /cc-|\bcv[vc]2?\b|\bcsc\b|\bcid\b|\bcard\b|\b(phone|mobile|cell|telephone)\b|(^|\W)your number|\(\d{3}\) ?\d{3}|\bdial|question|maiden|\bpet\b|school|street|birth|\bdob\b|\bssn\b|social security|post.?code|\bzip\b|\b(sort|area|country|referral|promo|coupon|gift|claim|discount|voucher|class|activation) code|have a code|amount|search|looking for|\btopic\b|message|comment|\breply\b|\bchat\b|account number|last (four|4) digits|\b(set|new|create|choose|change|card|atm|debit) .{0,12}(pin|passcode)\b/i;
  /** What is asked for comes first: "the code from the text message" is a code, "phone number for the code" is not. */
  const asked = (text) => {
    const at = A_CODE.exec(text);
    return at ? text.slice(0, at.index + at[0].length) : text;
  };
  const isNot = (text) => NOT_A_CODE.test(/\b(phone|mobile|text|message|sms) (verification |security |login )?(code|pin)\b/i.test(text) ? "" : asked(text));
  const cardOnPage = inputs.some((o) => /cc-number|card.?number/.test(hint(o)));
  const goesOnTo = once((el) => says(around(el).button ?? document.createElement("i")));
  /** Never for a sign-in code, whatever else speaks for it. Only the page saying "one-time-code" outweighs it. */
  const notCode = once((el) => {
    if (oneTime(el)) return false;
    const name = called(el);
    const sure = A_CODE.test(naming(el)) && !/^(enter |your |the )*security code$/i.test(naming(el).replace(/[^a-z ]/gi, "").trim());
    if (isNot(name) || isNot(naming(el)) || (el.maxLength > 1 && el.maxLength < 4) || /^(cc-|postal|bday)/.test(el.autocomplete)) return true;
    // What its author called it, and what stands around it, only where its own label does not settle it.
    if (!sure && (isNot([el.name, el.id].join(" ").replace(/[-_]/g, " ")) || /^tel/.test(el.autocomplete))) return true;
    if (!sure && (cardOnPage || before(el).some((t) => /\bcvv|\bcvc|back of (your|the)|\b(visa|mastercard|amex|american express|discover)\b|\b(card|payment|checkout)\b/i.test(t)))) return true;
    if (/\b(set|create|choose|change) (up )?(a |your |an )?(new )?(\S+ )?(pin|passcode)\b/i.test(before(el).at(-1) ?? "")) return true;
    return /^(post|reply|comment|publish|apply|redeem|join|pay|buy|purchase|place (your )?order|donate|search)\b/i.test(goesOnTo(el));
  });
  const codeLike = once((el) => {
    if (notCode(el)) return false;
    const own = naming(el);
    if (oneTime(el) || A_CODE.test(own) || (/\btan\b/i.test(own) && own.length < 20)) return true;
    return CODE.test(`${el.name} ${el.id}`.toLowerCase()) || (CODE_WORDS.test(own) && !/user|e-?mail|account/.test(hint(el)) && CODE.test(hint(el)));
  });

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
    const next = (a, b) => b && leaves(a.form) === leaves(b.form) && (b.maxLength === 1 || (small(b) && alike(a, b)));
    for (let i = 0; i < boxes.length; i += 1) {
      const first = boxes[i];
      if (first.disabled || !(first.maxLength === 1 || small(first) || oneTime(first))) continue;
      let n = 1;
      while (next(boxes[i + n - 1], boxes[i + n])) n += 1;
      const row = boxes.slice(i, i + n);
      if (n >= 4 && n <= 10 && (length === undefined || n === length) && !strays(first) && asksForCode(row)) return row;
      i += n - 1; // the whole row or none of it
    }
    return null;
  };
  /** Is it named as something other than a code? */
  const forElse = (el) => (!codeLike(el) && (ID.test(hint(el)) || OTHER.test(hint(el)) || (/\p{L}{2}/u.test(naming(el)) && !CODE_WORDS.test(naming(el))))) || notCode(el);
  /** In a form that sends it elsewhere, beside a box that may be for the code and does not: a stranger's, most likely. */
  const strays = (el) => leaves(el.form, around(el).button) && inputs.some((o) => o !== el && numeric(o) && !forElse(o) && !leaves(o.form, around(o).button));
  /** Where a one-time code goes: one field, or a row of one-digit boxes. */
  const codeAt = (length) => {
    const namely = (el) => strays(el) || (el.maxLength === 1 && !oneTime(el)) || forElse(el);
    const row = digitBoxes(length);
    if (row) return row;
    // A field that says it wants a one-time code. Failing that, and only on a
    // page with no password field (so not the sign-in form itself): the box
    // the cursor is in, or the page's only box. Never one that reads as a
    // name or e-mail address: a code typed there would be shown in the clear
    // and sent to the site as something else.
    const marked =
      inputs.find((el) => oneTime(el) && !strays(el)) ??
      inputs.find((el) => (numeric(el) || (el.type === "password" && el !== password)) && !namely(el) && codeLike(el)) ??
      inputs.find((el) => numeric(el) && !namely(el) && /token|code/.test(hint(el)));
    const loose = inputs.filter((el) => numeric(el) && !namely(el) && el.maxLength !== 1);
    let active = document.activeElement;
    while (active && active instanceof HTMLElement && inside(active)?.activeElement) active = inside(active).activeElement;
    const guessed = password ? undefined : loose.includes(active) ? active : loose.length === 1 ? loose[0] : undefined;
    // Sent on at once, a guess that is wrong is a code published: then the words right around the box have to say it.
    const field = marked ?? (guessed && how.submit && !asksForCode([guessed]) ? undefined : guessed);
    return field ? [field] : null;
  };
  /** Does this really ask for a code, by its own label or else by what stands right before it? */
  const asksForCode = (at) => {
    const [first] = at;
    if (at.length === 1 && codeLike(first)) return true;
    const [close = "", ...further] = [...(at.length > 1 ? [called(first)] : []), ...before(first)];
    if (at.some(notCode) || (close.length <= 60 && !/\b(never|don.t)\b/i.test(close) && isNot(close))) return false;
    // "Enter your phone number. We will text you a code": what is wanted now, and a code that is still to be sent is not it.
    const sentences = (text) => text.split(/(?<=[.!?:])\s+/);
    const wanted = sentences(close).find((t) => /\b(enter|type|provide|add)\b/i.test(t));
    if (wanted && isNot(wanted)) return false;
    const words = [naming(first), close, ...further].map((t) => sentences(t).filter((u) => !/(\bwill|\u2019ll|'ll|\bcan) (send|text|call)\b/i.test(u)).join(" "));
    if (at.length === 1 && /^[\d\s•x_-]{4,9}$/i.test(naming(first)) && words.some((t) => CODE_WORDS.test(t) || /two.?(factor|step)/i.test(t))) return true;
    if (words.some((t) => A_CODE.test(t) && !(isNot(t) && t.length <= 60))) return true;
    // Boxes for one digit each are rarely for anything else, so there less is enough. The words may also follow.
    if (at.length > 1 && !words.join("").trim()) return !isNot((first.form ?? up(first))?.innerText ?? "");
    return at.length > 1 && (at.some((el) => CODE.test(hint(el))) || words.some((t) => CODE_WORDS.test(t)) || !/\b(your|enter)\b/i.test(words.at(-1)) && A_CODE.test((up(up(first) ?? first) ?? first).innerText ?? ""));
  };

  // -- having the site text a code

  const MASK = String.raw`(?:[*•·●∗⁕◦#_xX…-]{2,}|\.{3}|…)[^\da-z]{0,4}\d{2,4}\b|\b(?:ending|ends)\s(?:in|with)\s\W*\d{2,4}\b`;
  const MASKED = new RegExp(MASK, "i");
  const TEXT = new RegExp(String.raw`^(text|sms)( message)?$|\b(text|sms)\b.*(\b(me|messages?|codes?|send|get|phone|mobile|number|verif\w+)\b|${MASK})|\b(send|get|receive|use|using|via|by)\b.*\b(text|sms)\b`, "i");
  // The whole of it, so that "Donate another way" is not one.
  const WAYS = /^\W*(or,? )?((try|use|choose|select|see|show|view|pick|get|verify|confirm|sign in|log in|i want to|need|have)( (it|me|in|a|an|the|with|using|via|by|to|use|try|code|codes|all|your|my|identity))* )?(other|another|different|more|alternat\w+)( (instant|quick|easy|secure|verification|authentication|sign.?in|log.?in|security|two.?step|2fa|available))* (ways?|options?|methods?)( to (get|receive) (a|the|your|my) code| to (sign|log) in| to verify( (it.?s|your|my)? ?(you|identity|me))?| for (signing|logging) in)?\W*$/i;
  const SEND = /^(send|continue|next|get|request|agree|text)\b/i;
  const CONFIRM = /^(submit|verify|confirm|ok|go|proceed)\b/i;
  const NEVER = /\bsize\b|resend|again|didn.?t|not receive|\b(terms|policy|privacy|learn|help|cancel|back|whatsapp|telegram|messenger|unsubscribe|opt.?out|stop|remove|delete|add|change|edit|update|trust)\b|e-?mail|\bcall\b|voice/i;
  // A button that may belong to something else on the page.
  const NOT_FOR_THIS = /\b(pay|buy|order|purchase|subscribe|premium|upgrade|delete|slide|feedback|app|shopping|quote|google|apple|facebook|microsoft|payment|transfer|bet|skip|protection|sign.?up|shipping|delivery)\b|[$€£]/i;
  const CONSENT = /\b(consent|agree|accept|rates|marketing|promotion\w*|offers|subscri\w*|enrol\w*|charge\w*|fees?|per month|a month|costs?|billed|billing|prices?|priced|euros?|dollars?|usd|eur|trust|remember|deducted|balance|premium|authori[sz]e|permission|debit|recurring|renews?|trial|signs? (you|me) up)\b|\bby (requesting|continuing|clicking|selecting|tapping|choosing)\b|\p{Sc}|\d[.,]\d\d\b/iu;
  const ABOUT = /verif|\bcodes?\b|passcode|identity|it.?s (really )?you|two.?(step|factor)|2.?step|\b2fa\b|authenticat|security check|one.?time/i;
  const OTHER_BUSINESS = /coupon|promo|discount|voucher|gift|receipt|invoice|\border\b|checkout|shipping|delivery|newsletter|invit|% off|survey|ticket|set.?up|settings|preferences|manage|pricing|\bfaq\b|text size/i;
  const OTHER_WAY = /e-?mail|@|\bcall\b|voice|authenticator app/i;
  const tidy = (text) => (text ?? "").replace(/\s+/g, " ").trim();
  const isRadio = (el) => el.matches("input[type=radio], [role=radio]");
  const picked = (el) => el.checked === true || el.getAttribute("aria-checked") === "true";
  const label = (el) => (isRadio(el) ? [...(el.labels ?? [])].map((l) => l.innerText || l.textContent).join("\n").trim() : "");
  const described = (el) =>
    tidy((el.getAttribute("aria-describedby") ?? "").split(/\s+/).map((id) => (id && el.getRootNode().getElementById?.(id)?.textContent) || "").join(" ") || el.getAttribute("aria-description"));
  /**
   * What a choice is called. For a round button what a screen reader would say, in the same order. A label may hold
   * the whole card, terms and all: then its first line, if that says it is the text. All of it goes into the offer.
   */
  const words = (el) => {
    if (!isRadio(el)) return tidy(says(el));
    const first = tidy(label(el).split("\n")[0]);
    return tidy(named(el) || el.getAttribute("aria-label") || (TEXT.test(first) && !NEVER.test(first) ? first : label(el)) || says(el));
  };
  const about = (el) => `${words(el)} ${label(el)} ${described(el)}`;
  const holds = (outer, el) => {
    for (let p = el; p; p = up(p)) if (p === outer) return true;
    return false;
  };
  const PRESSABLE = "button, a, summary, input[type=submit], input[type=button], input[type=radio], [role=button], [role=link], [role=radio], [role=option], [role=menuitem], [role=tab]";
  const can = (el) =>
    el.matches(PRESSABLE) &&
    // A radio is often drawn by something else, and is itself too small to be seen: then that has to be there.
    (shown(el) || (isRadio(el) && [...(el.labels ?? []), up(el)].some((e) => e && shown(e)))) && !el.disabled && el.getAttribute("aria-disabled") !== "true" &&
    // Only what stays on this site.
    !(el instanceof HTMLAnchorElement && /^https?:/.test(el.href) && new URL(el.href).origin !== origin);
  const choicesHere = () => everything
    .filter(can)
    .map((el) => ({ el, text: words(el) }))
    .filter(({ text }) => text && text.length <= 160 && !NEVER.test(text));

  /** The text that stands directly in a block, with the inline parts in it but not the blocks inside it. */
  const inline = (el) => /^(inline|contents)/.test(getComputedStyle(el).display);
  const seen = (el) => shown(el) || getComputedStyle(el).display === "contents";
  /** Words a style sheet writes before or after it: on the page they read like any other. */
  const written = (el, at) => { const text = /^"(.+)"$/.exec(getComputedStyle(el, at).content)?.[1] ?? ""; return /[\p{L}\d]/u.test(text) ? ` ${text} ` : ""; };
  const own = (el) => {
    const parts = [];
    const walk = (node) => {
      if (node instanceof HTMLElement) parts.push(written(node, "::before"));
      // Words put into a component from outside stand where its slot is.
      for (const n of node instanceof HTMLSlotElement && node.assignedNodes().length ? node.assignedNodes({ flatten: true }) : node.childNodes) {
        if (n.nodeType === 3) parts.push(n.data);
        else if (n instanceof HTMLImageElement && shown(n)) parts.push(` ${n.alt} `);
        else if (n instanceof HTMLElement && !n.matches("script, style, select, textarea, button, [role=button]") && !(n instanceof HTMLLabelElement && n.control && isRadio(n.control)) && inline(n) && seen(n)) walk(inside(n) ?? n);
        else parts.push(" ");
      }
      if (node instanceof HTMLElement) parts.push(written(node, "::after"));
    };
    walk(el instanceof HTMLElement ? (inside(el) ?? el) : el);
    if (el instanceof HTMLElement && inside(el)) parts.unshift(written(el, "::before")), parts.push(written(el, "::after"));
    return tidy(parts.join(""));
  };
  // Without a root there are none: the body of a page may still be on its way.
  const blocks = (root) => (!root ? [] : [root, ...(root instanceof HTMLElement && inside(root) ? below(inside(root)) : []), ...below(root)])
    .filter((e) => e instanceof HTMLElement && !e.matches("script, style, select, textarea, noscript") && !inline(e) && shown(e))
    .map((e) => ({ el: e, text: own(e) }))
    .filter(({ text }) => text)
    // By the sentence where it is long or also speaks of another way: the number, or the price at its end, counts for itself.
    .flatMap(({ el: e, text }) => (text.length > 200 || OTHER_WAY.test(text) ? text.split(/(?<=[.!?])\s+/) : [text]).map((t) => ({ el: e, text: t })));
  /** What the page says this is about, near `el`: the closest part around it with a heading or question on codes or on proving who you are. */
  const topic = (el) => {
    const heads = everything.filter((e) => e.matches("h1, h2, h3, h4, h5, h6, legend, label, p, div, span, [role=heading]") && !holds(e, el) && shown(e)).map((e) => ({ e, text: own(e) }))
      .filter(({ e, text }) => text && text.length <= 160 && ABOUT.test(text) && (e.matches("h1, h2, h3, h4, h5, h6, legend, [role=heading]") || /\b(how|where|which|choose|select|pick|send|sent|text)\b/i.test(text)) && !e.closest("button, a, nav, footer"));
    for (let root = up(el); root; root = up(root)) {
      const near = heads.filter(({ e }) => holds(root, e));
      if (near.length) return { root, off: near.some(({ text }) => OTHER_BUSINESS.test(text)) || OTHER_BUSINESS.test(heading()) };
    }
    return null;
  };
  const heading = () => everything.find((e) => /^H[12]$/.test(e.tagName) && shown(e))?.innerText ?? "";

  /** The ways on this page to have a text sent: round buttons, else buttons that say so, else one that sends a code beside words that say it goes out as a text. */
  const opens = (el) => el.matches("summary, [role=tab], [aria-expanded=false]");
  const textOptions = (all) => {
    const plain = all.filter(({ el }) => !opens(el));
    const choices = plain.some(({ text }) => TEXT.test(text)) ? plain : all;
    const says = choices.filter(({ text }) => TEXT.test(text));
    const radios = says.filter(({ el }) => isRadio(el));
    if (radios.length) return radios;
    if (says.length) return says;
    if (choices.some(({ el }) => isRadio(el))) return [];
    const told = blocks(document.body).some(({ text }) => /\b(text|sms)\b/i.test(text) && MASKED.test(text) && !/e-?mail|@|unavailable|not available|voice/i.test(text));
    return told ? choices.filter(({ el, text }) => isButton(el) && /^(send|get|request|receive)\b.*\b(code|passcode|pin)\b|^send( it)?$/i.test(text)) : [];
  };
  /** More than one number, or more than one way of texting: which one is for the person to say. */
  const manyOptions = (options) => {
    const digits = (el) => (MASKED.exec(about(el)) ?? [""])[0].replace(/\D/g, "");
    const numbers = everything.filter((el) => isRadio(el) && can(el) && MASKED.test(about(el)) && !OTHER_WAY.test(about(el)));
    const each = options.map(({ el }) => digits(el));
    return (each.length > 1 && !(each[0] && each.every((d) => d === each[0]))) || new Set(numbers.map(digits)).size > 1 ||
      everything.some((el) => el instanceof HTMLSelectElement && shown(el) && [...el.options].filter((o) => /\d{2,4}\W*$/.test(o.text)).length > 1);
  };
  /** Is this the page that asks how to send a code, with a text among the ways? A signed-in page may offer texts of its own. */
  const offersText = () => {
    const options = textOptions(choicesHere());
    if (!options.length) return false;
    const near = topic(options[0].el);
    return Boolean(near) && !near.off && !everything.some((el) => isButton(el) && /^save\b/i.test(says(el)));
  };
  /** What the owner is shown before `el` is pressed: its name and what the page says around it, the parts that matter first. */
  const offerOf = (el, text, button = null) => {
    const root = topic(el)?.root ?? document.body;
    const full = (e) => { const all = e instanceof HTMLInputElement ? says(e) : own(e); return all.length > says(e).length ? all : says(e); };
    const go = button ? tidy(full(button)) : "";
    const drawn = isRadio(el) ? "" : tidy(full(el));
    const mine = [el, ...(el.labels ?? []), ...(button ? [button] : [])];
    const others = everything.filter((e) => e.matches(PRESSABLE) && !holds(e, el) && !mine.some((m) => holds(m, e)));
    const refs = (e) => `${e.getAttribute("aria-labelledby") ?? ""} ${e.getAttribute("aria-describedby") ?? ""}`.split(/\s+/).filter(Boolean);
    const named = new Set(others.flatMap(refs));
    for (const id of mine.flatMap(refs)) named.delete(id);
    const taken = new Set(others.flatMap((o) => [o, ...(o.labels ?? [])]));
    const theirs = (e) => {
      for (let at = e; at; at = up(at)) if (taken.has(at)) return true;
      return named.has(e.id);
    };
    const rest = (e, t) => !mine.some((m) => holds(m, e)) && !e.closest("nav");
    // A page with little on it is shown whole. On a longer one terms count wherever they stand, the rest from the part this belongs to.
    const short = (document.body?.innerText ?? "").length <= 1500;
    const ticked = (e) => [...(e.control ? [e.control] : e.querySelectorAll("input[type=checkbox], [role=checkbox]"))].some(picked);
    const kept = (e, t) => (CONSENT.test(t) || ticked(e) ? !e.closest("button") : !theirs(e) && (!OTHER_WAY.test(t) || (/\b(text|sms)\b/i.test(t) && MASKED.test(t))));
    const inRoot = blocks(root).filter(({ el: e, text: t }) => rest(e, t) && kept(e, t));
    const outside = root === document.body ? [] : blocks(document.body).filter(({ el: e, text: t }) => !holds(root, e) && rest(e, t) && kept(e, t) && (short || CONSENT.test(t) || ticked(e) || (MASKED.test(t) && /\b(phone|text|sms|mobile|number)\b/i.test(t))));
    const around = [...inRoot, ...outside].map(({ text: t }) => t);
    const rank = (t) => (MASKED.test(t) ? 0 : /\p{Sc}|\d[.,]\d\d\b|\bcosts?\b|month/iu.test(t) ? 1 : CONSENT.test(t) ? 2 : 3);
    const name = go ? `${text} → ${go}` : text;
    const said = [...(name.length > 80 ? [name] : []), tidy(label(el)), drawn, described(el), tidy(el.title), ...(button ? [described(button), tidy(button.title)] : []), ...[0, 1, 2, 3].flatMap((r) => around.filter((t) => rank(t) === r))].filter((t) => t && t !== text);
    const once = said.filter((t, i) => !said.some((o, k) => o.includes(t) && (o.length > t.length || k < i)));
    const whole = once.join(" · ") || "(nothing beside it)";
    let sum = 7;
    for (const c of whole) sum = (sum * 31 + c.codePointAt(0)) % 4294967291;
    return { button: name.length > 80 ? `${name.slice(0, 79)}…` : name, says: whole.length > 500 ? `${whole.slice(0, 480)}… (cut short)` : whole, full: sum };
  };

  if (step === "text") {
    // At most one press per call, and none before the owner has answered:
    //   what.opening  they tapped "text me instead": the page's "other ways" may be opened to find that option.
    //   what.agreed   the offer they said yes to, as they saw it. Only that is pressed, and only while it still reads
    //                 the same; whatever else would have to be pressed comes back as an offer of its own.
    //   what.sent     that was pressed. what.pressed: all that was. what.idle: looks since then that led to nothing.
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
    /** A box still to be filled in beside this button, such as "the last 4 digits of your number": not ours to press then. */
    const wanting = (button) => {
      let root = button.form ?? up(button);
      while (root && !inputs.some((i) => holds(root, i)) && root !== document.body) root = up(root);
      return Boolean(root) && inputs.some((i) => holds(root, i) && numeric(i) && !i.value && !OTHER.test(hint(i)));
    };
    const same = (offer) => Boolean(what.agreed) && offer.says === what.agreed.says && offer.full === what.agreed.full;
    const agreed = (offer) => same(offer) && offer.button === what.agreed.button;
    const options = textOptions(choices.filter(({ el, text }) => !(opens(el) && pressed.has(text))));
    // In every frame of the site: those that are about something else are left alone.
    if (!what.opening && !what.sent && !what.pressed.length && !offersText()) return state;

    if (what.sent) {
      // A site may want it confirmed once more. Not while the page is still the one from before, nor once it has a box for the code.
      if (state.code || (what.idle ?? 0) < 3 || options.some(({ text }) => pressed.has(text))) return state;
      const more = choices.find(({ el, text }) => isButton(el) && SEND.test(text) && !NOT_FOR_THIS.test(text) && !pressed.has(text));
      if (!more) return state;
      if (wanting(more.el)) return { ...state, stuck: "wanting" };
      const offer = offerOf(more.el, more.text);
      return agreed(offer) ? { ...press(more.el, more.text), sends: true } : { ...state, offer };
    }
    if (options.length && manyOptions(options)) return { ...state, several: true, stuck: "several" };
    if (!options.length) {
      // Choosing it was enough on some pages: they are at the code already.
      if (what.agreed && state.code && what.pressed.some((p) => p.startsWith("choose "))) return { ...state, did: "chosen", sends: true };
      // They said yes to one that only unfolded something, a tab say: what sends it is an offer of its own.
      const then = what.agreed && what.pressed.length ? choices.find(({ el, text }) => isButton(el) && !opens(el) && SEND.test(text) && !NOT_FOR_THIS.test(text) && !pressed.has(text)) : null;
      if (then) {
        const offer = offerOf(then.el, then.text);
        return agreed(offer) ? { ...press(then.el, then.text), sends: true } : { ...state, offer };
      }
      const ways = what.opening && what.pressed.length < 2
        ? choices.find(({ text }) => WAYS.test(text) && !pressed.has(text))
        : null;
      return ways ? press(ways.el, ways.text) : state;
    }
    const [{ el, text }] = options;
    if (!isRadio(el)) {
      const offer = offerOf(el, text);
      return agreed(offer) ? { ...press(el, text), sends: !opens(el) } : { ...state, offer };
    }
    // The button that sends it on: of its own form, else the closest one around it. The owner is shown its name too.
    const sendsOn = (e) => { const t = says(e); return isButton(e) && !isRadio(e) && !opens(e) && t && !NEVER.test(t) && !NOT_FOR_THIS.test(t) && (SEND.test(t) || CONFIRM.test(t) || (el.form && e.type === "submit" && e.form === el.form)); };
    let button = el.form ? [...el.form.elements].find(sendsOn) : null;
    for (let root = up(el); root && !button; root = up(root)) button = below(root).find(sendsOn);
    const go = button ? says(button) : "";
    const offer = offerOf(el, text, button);
    // Once the option is chosen the button may change its name, as eBay's does: to a plain one, that is no news.
    const PLAIN = /^(continue|next|submit|confirm|ok|go|(send|get|request|text|verify)( (me|it|now|a|the|my|code|text|sms|message|verification|security))*)$/i;
    if (!agreed(offer) && !(same(offer) && what.agreed.button.startsWith(`${text} → `.slice(0, 79)) && PLAIN.test(go))) return { ...state, offer };
    if (!picked(el)) {
      // Some pages listen on the words beside it and not on the button itself: its label first, then the words, then the button.
      const same = everything.filter((e) => e.matches("h1, h2, h3, h4, h5, h6, span, p, div") && shown(e) && tidy(e.innerText) === text && !e.closest("button, a, [role=button], [role=link]"));
      const spots = [...(el.labels ?? []), ...same.slice(-1), el];
      const n = spots.findIndex((_, i) => !pressed.has(`choose ${i}`));
      return n < 0 ? { ...state, stuck: "unchosen" } : press(spots[n], `choose ${n}`);
    }
    // One that only says "verify" may be about to change its name, so that is given a moment.
    if (button && !SEND.test(go) && (what.idle ?? 0) < 8) return state;
    if (button && wanting(button)) return { ...state, stuck: "wanting" };
    return button ? { ...press(button, go), sends: true } : { ...state, stuck: "unsendable" };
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
      sure: Boolean(code && (code.length > 1 || codeLike(code[0]))),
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
