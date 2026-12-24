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
 *   "ask"   what else the page wants at this step, in its own words, for
 *           the owner to answer. "pick" presses the choice they made; "fill"
 *           with `answers` puts in what they typed. Both only while the page
 *           still reads as it did when they were asked.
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

  /**
   * Press it. A link that runs a script ("javascript:", as old ASP.NET pages have for buttons) does nothing when an
   * extension presses it from its own world, so background.js presses that one in the page's (pressMarked).
   */
  const click = (el) => {
    const link = el.closest("a[href]");
    if (!/^\s*javascript:/i.test(link?.getAttribute("href") ?? "") || !globalThis.chrome?.runtime?.id) return el.click();
    const mark = crypto.randomUUID();
    el.setAttribute("data-agent-auth-press", mark);
    chrome.runtime.sendMessage({ type: "press", mark }).catch(() => el.removeAttribute("data-agent-auth-press"));
  };

  // -- the button that sends a sign-in on

  const SIGN_IN = /\b(sign|log)[\s-]?(me\s)?(in|on)\b|anmelden|einloggen|connexion|se connecter|iniciar sesi|acceder|entrar|accedi|inloggen/i;
  const ONWARD = /^(continue|next|submit|verify|confirm|go|enter|proceed|unlock|authenticate|weiter|suivant|continuer|siguiente|continuar|avanti|volgende)\b/i;
  const CHAT = /comment|message|\bmsg|chat|reply/i;
  const NOT_THIS =
    /show|hide|toggle|reveal|visib|clear|forg[eo]t|reset|trouble|sign[\s-]?up|regist(?!ered (user|customer|member|client)s?\b)|create|join|subscri|search|\b(with|using|via|mit|avec|con)\b.*(google|apple|facebook|microsoft|github|twitter|linkedin|amazon|okta)|^(google|apple|facebook|microsoft|github|twitter|x|linkedin|amazon)$|\bsso\b|single sign|passkey|security key|\bqr\b|cancel|\bback\b|resend|send|help|another|different|other|\bsms\b|text me|e-?mail me|menu|close|save|update/i;
  const SIGN_UP = /sign[\s-]?up|regist(?!ered (user|customer|member|client)s?\b)|create|join|subscri/i;
  const isButton = (el) => el.matches("button, input[type=submit], input[type=button], input[type=image], [role=button]") && shown(el);
  const worth = (el) => {
    const text = says(el);
    if (NOT_THIS.test(text)) return 0;
    if (sendsAway(el)) return 0;
    return (SIGN_IN.test(text) ? 4 : ONWARD.test(text) ? 3 : 0) + (el.type === "submit" || el.type === "image" ? 1 : 0);
  };
  /** The other address that what is in the form goes to when this button (or the form by itself) sends it, or "". */
  const leaves = (form, button) => {
    const by = /^(submit|image)$/.test(button?.type) ? button.getAttribute("formaction") : null;
    const to = by || form?.getAttribute("action");
    if (!to || !URL.canParse(to, document.baseURI)) return "";
    const { protocol, origin: at } = new URL(to, document.baseURI);
    return /^https?:$/.test(protocol) && at !== origin ? at : "";
  };
  /** Anyone may write a button into a comment that sends a form elsewhere. */
  const sendsAway = (button) => button.hasAttribute("formaction") && leaves(null, button);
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
      const button = best(own) ?? (own.every((b) => sendsAway(b) || NOT_THIS.test(says(b))) ? below(form).find((b) => isButton(b) && sendsAway(b) && !NOT_THIS.test(says(b))) ?? null : null);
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

  // -- what the agent pointed out
  //
  // `how.fields`: a selector or the visible name of a box or button, for each of "username", "password", "code" and
  // "button", and lists of them for "boxes" and "choices". The agent has looked at the page, so where it names one,
  // that one is used and no other. But it is not believed: it may be wrong, or have been talked into it by the page.
  // So each has to be one thing that can be seen, of the right kind, and the phone shows what the page calls it.

  const given = how.fields ?? {};
  /** Can a person get at it? As shown(), but a box that only seems see-through, because it lies in a part that fades in, counts if it is what a click there would hit. */
  const reachable = (el) => {
    if (shown(el)) return true;
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    if (!(box.width > 8 && box.height > 8) || style.visibility === "hidden" || style.display === "none" || style.opacity === "0") return false;
    const root = el.getRootNode();
    return (root.elementFromPoint ?? document.elementFromPoint).call(root.elementFromPoint ? root : document, box.x + box.width / 2, box.y + box.height / 2) === el;
  };
  const plainText = (text) => (text ?? "").replace(/\s+/g, " ").trim().toLowerCase().replace(/[\s:*]+$/, "");
  const point = once((key) => {
    const [kind, wanted] = key.split(/:(.*)/s);
    const PRESS = "button, a, summary, input[type=submit], input[type=button], input[type=image], input[type=radio], input[type=checkbox], [role=button], [role=link], [role=radio], [role=option], [role=menuitem], [role=tab]";
    const fits = kind === "press" ? (el) => el.matches(PRESS) : (el) => (el instanceof HTMLInputElement && !/^(checkbox|radio|hidden|submit|button|image|reset|file|range|color)$/.test(el.type)) || el instanceof HTMLSelectElement;
    let found = [];
    try {
      found = everything.filter((el) => el.matches(wanted));
    } catch {
      // not a selector, then its name
    }
    if (found.length > 20) return { why: "several" };
    /** What a press there really presses: a word in a button is the whole button, and a part with several buttons is none of them. */
    const pressed = (el) => {
      if (el.closest(PRESS)) return [el.closest(PRESS)];
      if (el.matches("input, select, textarea")) return [];
      while (up(el) && up(el) !== document.body && getComputedStyle(up(el)).cursor === "pointer") el = up(el);
      return below(el).some((e) => e.matches(`${PRESS}, input, select, textarea`)) ? [] : [el];
    };
    // The part around it was meant, or a label.
    found = found.flatMap((el) => {
      if (fits(el)) return [el];
      const label = el.closest("label");
      if (label?.control) return fits(label.control) ? [label.control] : [];
      const inner = below(el).filter(fits);
      return inner.length === 1 ? inner : kind === "press" ? pressed(el) : [];
    });
    if (!found.length) {
      const name = plainText(wanted);
      // What stands right before a box is its name to whoever looks at the page, label or not.
      const beside = (el) => {
        for (let at = el, n = 0; at && n < 3; at = up(at), n += 1) {
          const text = at.previousElementSibling?.innerText?.trim();
          if (text) return text.length <= 80 ? text : "";
        }
        return "";
      };
      const names = (el) => [kind === "box" ? beside(el) : "", el.getAttribute("aria-label"), el.placeholder, named(el), ...[...(el.labels ?? [])].map(labelText), ...(kind === "press" ? [says(el)] : [])].map(plainText);
      found = everything.filter((el) => fits(el) && names(el).includes(name));
      // Drawn as a button, and nothing in the page says that it is one.
      if (!found.length && kind === "press") found = everything.filter((el) => !el.children.length && getComputedStyle(el).cursor === "pointer" && plainText(el.textContent) === name).flatMap(pressed);
    }
    found = [...new Set(found)].filter((el) => reachable(el) || (/^(radio|checkbox)$/.test(el.type) && [...(el.labels ?? [])].some(shown)));
    return found.length === 1 ? { el: found[0] } : { why: found.length ? "several" : "none", all: found };
  });
  /** The element the agent meant, or null. `trouble` says why not. */
  const trouble = {};
  const pointed = (what, kind = "box", beside = null) => {
    if (typeof given[what] !== "string") return null;
    let { el, why, all } = point(`${kind}:${given[what]}`);
    if (why === "several" && kind === "press" && all && beside) {
      // "Sign in" is also a link at the top of the page: the one that goes with the box.
      const { root } = around(beside);
      const own = all.filter((b) => (beside.form ? b.form === beside.form : below(root).includes(b)));
      if (own.length === 1) [el, why] = [own[0], undefined];
    }
    if (why) trouble[what] = why;
    if (el && what === "username" && el.readOnly && el.value) return null; // given already; knows() sees to whose it is
    if (el && kind === "box" && (el.disabled || el.readOnly)) return (trouble[what] = "wrong_kind"), null;
    if (el && kind === "box" && el instanceof HTMLInputElement && !inputs.includes(el)) inputs.push(el);
    return el ?? null;
  };

  // -- which field is which

  const oneTime = (el) => /one-time-code/.test(el.autocomplete);
  /** A label's words, without the entries of a list that stands inside it. */
  const labelText = (l) => (l.querySelector("select") ? [...l.childNodes].filter((n) => !(n instanceof Element && (n.matches("select") || n.querySelector("select")))).map((n) => n.textContent).join(" ") : l.textContent);
  /** What a person reads as the box's name, not what its author called it. */
  const naming = (el) => [el.placeholder, el.getAttribute("aria-label"), named(el), el.title, ...[...(el.labels ?? [])].map(labelText)].join(" ").replace(/\s+/g, " ").trim();
  /** Hidden while it is typed, but a question of its own: "First pet?", "Character 2 of your memorable word". */
  const PASSWORD = /pass.?(w|phrase)|\bpwd\b|kennwort|contrase|mot de passe|senha|parola|wachtwoord|l[öo]senord|adgangskode|passord|salasana|has[łl]o|heslo|пароль|[şs]ifre|\bpw\b|-password|パスワード|비밀번호|密码/i;
  const isAnswer = (el) => /[?？]|\b(answer|memorable|characters?|maiden|antwort|respuesta|r[ée]ponse|risposta)\b/i.test(naming(el)) && !PASSWORD.test(`${naming(el)} ${el.name} ${el.id} ${el.autocomplete}`);
  const isPassword = (el) => el.type === "password" && !isAnswer(el) && !oneTime(el) && el.maxLength !== 1 && !/otp|one.?time|totp|2fa|mfa/.test(hint(el));
  /** The sign-in password field: of several, not a sign-up or change-password form's. */
  const passwords = inputs.filter(isPassword).map((el) => {
    const place = around(el);
    const many = within(place.root).filter(isPassword).length > 1;
    const points = (/current-password/.test(el.autocomplete) ? 4 : 0) - (/new-password/.test(el.autocomplete) ? 1 : 0) - (many ? 3 : 0) - (leaves(el.form, place.button) ? 10 : 0) + (place.button && SIGN_IN.test(says(place.button)) ? 2 : 0);
    return { el, place, points, many };
  });
  const likeliest = passwords.reduce((a, b) => (a && a.points >= b.points ? a : b), null);
  // Only on the page that it was named for: "Continue", or the first button, is something else on the next one.
  const boxesNamed = ["username", "password", "code"].filter((k) => typeof given[k] === "string");
  const theirs = !boxesNamed.length || boxesNamed.some((k) => point(`box:${given[k]}`).el)
    ? pointed("button", "press", boxesNamed.map((k) => point(`box:${given[k]}`).el).find(Boolean) ?? [given.boxes ?? []].flat().map((b) => point(`box:${b}`).el).find(Boolean) ?? likeliest?.el)
    : null;
  /** Where a field belongs, with the button the agent named for it. */
  const placed = (el) => (theirs ? { ...around(el), button: theirs } : around(el));
  const chosen = (() => {
    if (!("password" in given)) return likeliest && theirs ? { ...likeliest, place: placed(likeliest.el) } : likeliest;
    const el = pointed("password");
    if (!el) return null;
    // Only what hides what is typed, and is no box for a new one.
    if (el.type !== "password" || el.maxLength === 1 || isAnswer(el) || oneTime(el)) return (trouble.password = "wrong_kind"), null;
    const known = passwords.find((p) => p.el === el);
    if (/new-password/.test(el.autocomplete) && (known?.many || !SIGN_IN.test(says(theirs ?? around(el).button ?? document.createElement("i"))))) return (trouble.password = "wrong_kind"), null;
    // Anyone may write a form into a comment. Where another one says more plainly that it is the sign-in, this is not it.
    if (likeliest && likeliest.el !== el && likeliest.points > (known?.points ?? 0) && likeliest.points >= 2) return (trouble.password = "plainer"), null;
    return { el, place: placed(el), points: 9, many: Boolean(el.form) && within(el.form).filter((o) => o === el || isPassword(o)).length > 1 && !/current-password/.test(el.autocomplete) };
  })();
  const password = chosen?.el;
  // Two empty password boxes together and neither says it wants the current one: that is not signing in.
  // Nor is one whose only way on is "Create account".
  const signUp = Boolean(
    chosen &&
      !/current-password/.test(password.autocomplete) &&
      (chosen.many || (!(chosen.place.button && worth(chosen.place.button) >= 3) && chosen.place.others.some((b) => SIGN_UP.test(says(b))))),
  );
  const CODE = /otp|one.?time|totp|2fa|mfa|verif|passcode|\botc\b|(security|auth\w*|login|sign.?in|access|\d.?digit|six.?digit) ?.?code/;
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
  const guessedName = (() => {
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
  const name = (() => {
    const el = "username" in given ? pointed("username") : null;
    if (!el) return "username" in given && !password ? null : guessedName && theirs && !password ? { ...guessedName, place: placed(guessedName.el) } : guessedName;
    if (!texty(el) || oneTime(el) || OTHER.test(hint(el)) || CHAT.test(hint(el))) return (trouble.username = "wrong_kind"), null;
    return { el, place: password ? chosen.place : placed(el), sure: true };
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
  /** A box to write to others in, by its author's name for it, and one whose button sends or posts what is in it. */
  const chats = (el) => CHAT.test(`${el.name} ${el.id}`) && !/code|otp/i.test(`${el.name} ${el.id}`);
  const posts = (el) => /^\W*(send|post|reply|comment|publish|enviar|envoyer|senden|absenden|invia|publi\w*)\W*$/i.test(says(theirs ?? around(el).button ?? around(el).others.find((b) => b.type === "submit") ?? document.createElement("i")));
  /** Is it named as something other than a code? */
  const forElse = (el) => (!codeLike(el) && (ID.test(hint(el)) || OTHER.test(hint(el)) || (/\p{L}{2}/u.test(naming(el)) && !CODE_WORDS.test(naming(el))))) || notCode(el);
  /** In a form that sends it elsewhere, beside a box that may be for the code and does not: a stranger's, most likely. */
  const strays = (el) => leaves(el.form, around(el).button) && inputs.some((o) => o !== el && numeric(o) && !forElse(o) && !leaves(o.form, around(o).button));
  /** Where a one-time code goes: one field, or a row of one-digit boxes. */
  const codeAt = (length) => {
    if ("code" in given) {
      const el = pointed("code");
      if (el) {
        // Not where it would be read by others or mean something else. The rest is for the owner to see on the phone.
        if (!(numeric(el) || el.type === "password") || el === password || (!oneTime(el) && (notCode(el) || (!codeLike(el) && (OTHER.test(hint(el)) || /user|e-?mail|login|account/.test(hint(el))))))) return (trouble.code = "wrong_kind"), null;
        if ((!codeLike(el) || chats(el)) && posts(el)) return (trouble.code = "wrong_kind"), null;
        if (el.maxLength !== 1) return [el];
        const boxes = inputs.filter((o) => o.maxLength === 1 && (numeric(o) || o.type === "password") && around(o).root === around(el).root);
        return boxes.length >= 4 && boxes.length <= 10 && boxes.includes(el) ? boxes : ((trouble.code = "wrong_kind"), null);
      }
    }
    const namely = (el) => strays(el) || (chats(el) && posts(el)) || (el.maxLength === 1 && !oneTime(el)) || forElse(el);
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
    if ("code" in given && at.includes(pointed("code"))) return true; // the agent says so, and it is no box for anything else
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

  /** The button that sends a choice on: of its own form, else the closest one around it. */
  const sendsOnFrom = (el) => {
    const sendsOn = (e) => { const t = says(e); return isButton(e) && !isRadio(e) && !opens(e) && t && !NEVER.test(t) && !NOT_FOR_THIS.test(t) && (SEND.test(t) || CONFIRM.test(t) || (el.form && e.type === "submit" && e.form === el.form)); };
    let button = el.form ? [...el.form.elements].find(sendsOn) : null;
    for (let root = up(el); root && !button; root = up(root)) button = below(root).find(sendsOn);
    return button ?? null;
  };
  const PLAIN = /^(continue|next|submit|confirm|ok|go|(send|get|request|text|verify)( (me|it|now|a|the|my|code|text|sms|message|verification|security))*)$/i;
  /** Press it after this function has returned: it may be a link. */
  const tap = (el) => {
    setTimeout(() => {
      // As a mouse would: some pages act as the button goes down. Then the click itself. After this has returned: it may be a link.
      for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup"]) {
        const Kind = type.startsWith("pointer") ? PointerEvent : MouseEvent;
        el.dispatchEvent(new Kind(type, { bubbles: true, composed: true, cancelable: true, view: window, detail: 1, isPrimary: true, pointerType: "mouse", buttons: type.endsWith("down") ? 1 : 0 }));
      }
      click(el);
    }, 0);
  };

  // -- anything else a page wants at a step of a sign-in, put to the owner in the page's own words
  //
  // Nothing here knows a kind of page. What is there to fill in or to choose, and the words around it, are read as
  // they stand; what it means is for the person who reads them on the phone.

  // A press that costs money or ends something: by what the name begins with, or what it agrees to. "Contoso Pay" is only a name.
  const RISKY = /^[^\p{L}\d]*(yes,? |and )?(pay|buy|purchase|order|subscribe|upgrade|donate|transfer|delete|deactivate|sign ?up|register|place (the |my |your |an )?order|complete (the |my |your )?(purchase|order|payment)|(close|cancel|end) .{0,20}(account|membership|contract)|jetzt (kaufen|bestellen|bezahlen)|kaufen|abonnieren|s.abonner|suscribirse|assinar|abbonati|bestellen|bezahlen|zahlungspflichtig|l[öo]schen|k[üu]ndigen|acheter|payer|commander|supprimer|comprar|pagar|eliminar|excluir|acquista|paga|kopen|betalen|betala|k[öo]p|verwijder\w*|購入|支払|注文|削除|create (an? )?(new )?account)\b|^\W*(sign|log) ?(out|off)\W*$|\b(accept|agree|confirm|continue|yes|authori[sz]e|approve|start)\b.*\b(pay|payment|purchase|buy|order|transfer|subscription|subscribe|delete|trial)\b|\p{Sc} ?\d|\d ?\p{Sc}|\d ?(usd|eur|gbp|chf|sek|nok|dkk|kr|z[łl]|k[čc]|ft|円|dollars?|euros?)(?![\p{L}])/iu;
  const ASIDE = /^\W*((our|your|the|get|need|more|visit|contact|view|read) )*(privacy|terms|cookie|support|contact|learn more|about|language|cancel|back|home|feedback|accessib|legal|customer service|impressum|datenschutz|hilfe|aide|ayuda|mentions l[ée]gales|(sign|log) ?out|cerrar|zur[üu]ck|retour|volver)\b.{0,30}$|^\W*(need )?(help|having trouble|trouble)\b|^.{0,40}\b(terms|policy|conditions)\W*$/i;
  const WAITING = /\b(approve|tap (yes|the|on)|open (the|your) .{0,30}\bapp|check your (phone|device|e-?mail|inbox)|notification|waiting for|we.{0,8}(sent|e-?mailed) .{0,40}\blink|sign.in link|confirm (it )?on your|enter (this|the) (number|code) (in|on)|use .{0,40}\bapp to (confirm|approve|sign|log|continue|verify)|best[äa]tigen sie .{0,60}\bapp|freigabe|approuve[zr]|validez .{0,40}appli|notificaci[óo]n|aprueb[ae]|abra (o|el|la) .{0,20}\bapp|apri .{0,20}\bapp|open de .{0,20}\bapp|\w*(link|enlace|lien) .{0,30}(gestuurd|gemaild|enviad[oa]|envoy[ée])|(gesendet|geschickt|enviamos|envoy[ée]|inviato|gestuurd|gemaild) .{0,60}\b(link|enlace|lien))\b|承認|アプリで|確認してください/i;
  const DEVICE = /\b(app|phone|device|authenticator|handy|smartphone|ger[äa]t|t[ée]l[ée]phone|appareil|m[óo]vil|tel[ée]fono)\b|アプリ|スマートフォン|端末/i;
  // What a step of a sign-in is about, in a heading, a question or the name of a box. Never enough to press anything: only to ask.
  const STEP = /verif|identi(ty|t[äa]t|t[ée]|dad)|it.?s (really )?you|two.?(step|factor)|2.?step|\b2fa\b|authenticat|security (check|question|code|key|info)|one.?time|passcode|memorable|secret (word|question|answer)|recovery|(sign(ed|ing)?|log(ged|ging)?) ?-?(in|on)\b|(your|this|recogni[sz]ed?) (device|browser|computer)\b|confirm (your|that)\b|trust|remember (this|me)|protect your account|\bon file\b|one (more|last|final) (step|thing)|passkey|(choose|select|pick|which|use) (an? |your |the |which )?(account|organi[sz]ation|workspace|property|profile|tenant)|(updated?|new|changed?|changes to) .{0,30}\b(terms|polic|agreement|conditions)|\bterms\b.{0,40}\b(changed|updated)|best[äa]tig|anmeld|eingeloggt|sicherheit|\btan\b|freigabe|v[ée]rifi|connect[ée]|connexion|confiance|appareil|dispositivo|s[ée]curit[ée]|verific|sesi[óo]n|seguridad|konto (aus)?w[äa]hlen|welche[smnr]? .{0,12}(konto|profil)|angemeldet|llave de acceso|conditions g[ée]n[ée]rales .{0,20}([ée]volu|chang)|using your account|another device|(over|under|least) (16|18|21)\b|(16|18|21) (or|years|and) |w[äa]hlen sie .{0,20}(konto|profil)|neue .{0,20}(bedingungen|agb)|passkey|vertrauen|conditions .{0,40}(chang|jour|nouvelles)|nouvelles conditions|validez|choisissez .{0,20}(compte|profil)|elige .{0,20}(cuenta|perfil)|nuevos? t[ée]rminos|clave de acceso|l[íi]mite de dispositivos|escolha .{0,20}(conta|perfil)|confirme|identidade|enviar .{0,10}c[óo]digo|seguran[çc]a|entrar com|verifica|scegli .{0,20}(profilo|account|azienda)|domanda|accesso|sicurezza|kies .{0,30}(account|profiel|manier)|bevestig|inlog|aangemeld|beveiliging|controlevraag|\bage\b|how old|born|match(ing)? .{0,10}number|too many devices|device limit|アカウント(を|の)?選択|規約|信頼|パスキー|本人確認|確認|認証|ログイン|秘密の質問|인증|로그인|验证|登录/i;
  const QUIET = /\b\d{1,2}:\d\d\b|\b\d{1,3}(?=\W{0,3}(s|sec|secs|seconds?|sekunden?|secondes?|segundos?)\b)|\b\d{1,3}(?=\s*秒)|(?<=\b(in|expires?|remaining|left|noch|dans|en) )\d{1,2}(?= ?(min|minutes?|minuten)\b)/gi;
  const calm = (text) => text.replace(QUIET, "#");
  const TYPED = Symbol.for("agent-auth.typed"); // the boxes an answer was put into, in this document: what is in them is never read out
  const NAMES = Symbol.for("agent-auth.typed-names"); // and what they are called: a page may draw them anew as one types
  const nameKey = (el) => `${el.name ?? ""}|${calm(tidy(called(el)))}`;
  const typedInto = (el) => Boolean(globalThis[TYPED]?.has(el)) || (el instanceof HTMLInputElement && Boolean(globalThis[NAMES]?.has(nameKey(el))));
  const total = (value) => {
    let sum = 7;
    for (const c of JSON.stringify(value)) sum = (sum * 31 + c.codePointAt(0)) % 4294967291;
    return sum;
  };
  const COSTS = /\p{Sc}|\d[.,]\d\d\b|\b(charge[ds]?|fees?|costs?|per month|(a|every) month|monthly|subscri\w+|dollars?|euros?|usd|eur|gbp|kosten|euro|prix|precio)\b/iu;
  const aboutCookies = (e) => /cookie/i.test(e.innerText) && !COSTS.test(e.innerText) && e.innerText.length < 3000 && !inputs.some((i) => holds(e, i));
  /** A window that lies over the page is what is being asked; the page behind it is not. */
  const front = () => {
    const over = everything.filter((e) => e.matches("dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true]") && shown(e) && below(e).some((x) => can(x) || inputs.includes(x)) &&
      !aboutCookies(e));
    return over.filter((e) => !over.some((o) => o !== e && holds(e, o))).at(-1) ?? null;
  };
  const optionsOf = (list) => [...list.options].filter((o) => !o.disabled && tidy(o.text) && !blank(o));
  const blank = (o) => o.value === "" || /^\W*$|^\W*(please )?(choose|select|pick|w[äa]hlen|bitte|choisi|s[ée]lection|elija|seleccion|選択|day|month|year|tag|monat|jahr)\b/i.test(tidy(o.text));
  /** The entry of a list that an answer means: its own words, or the same number. */
  const meant = (list, answer) => {
    const t = tidy(answer).toLowerCase();
    const all = optionsOf(list);
    return all.find((o) => tidy(o.text).toLowerCase() === t) ?? all.find((o) => o.value.toLowerCase() === t) ??
      (/^\d+$/.test(t) ? all.find((o) => /^\d+$/.test(tidy(o.text)) && Number(tidy(o.text)) === Number(t)) : undefined) ?? (/^\d+$/.test(t) ? all.find((o) => /^\d+$/.test(o.value) && Number(o.value) === Number(t)) : undefined);
  };
  const isoDate = (text) => {
    const [, y, m, d] = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(tidy(text)) ?? [];
    const iso = y && `${y}-${m.padStart(2, "0")}-${d.padStart(2, "0")}`;
    const at = new Date(`${iso}T00:00:00Z`);
    return iso && !Number.isNaN(at.getTime()) && at.toISOString().startsWith(iso) ? iso : null; // not 31 February
  };
  const isTicked = (el) => (el.matches("input[type=checkbox]") ? el.checked : el.matches("[role=checkbox], [role=switch]") && el.getAttribute("aria-checked") === "true");
  const TRUST = /trust|remember|recogni[sz]e|don.?t ask|do not ask|keep me|this (device|browser|computer)|angemeldet bleiben|merken|vertrauen|se souvenir|recordar/i;
  const tickSays = (el) => {
    const near = tidy(el.parentElement?.innerText);
    return tidy([el.getAttribute("aria-label"), named(el), ...[...(el.labels ?? [])].map((l) => l.innerText)].join(" ")) || (near.length <= 160 ? near : "") || el.name || "a box without a name";
  };
  /** Would leaving this ticked have the site remember the browser? "Do not remember this device" would not. */
  const trusts = (el) => TRUST.test(`${el.name} ${el.id} ${tickSays(el)}`) && !/\b(do not|don.?t|never|nicht|ne pas|no)\b(?!.{0,4}\b(ask|require|prompt|challenge)\b)|forget|\bshar(e|ed|ing)\b|partner|vergess|oubli|olvid/i.test(tickSays(el));
  /** "Trust this device", ticked by the site beforehand: that would spare later sign-ins a step, which is for the owner to decide, and nobody has asked them. (auth/code_box.py does the same.) */
  const untrust = () => {
    for (const el of everything.filter(isTicked)) {
      if (!trusts(el)) continue;
      el.click();
      if (isTicked(el)) el.labels?.[0]?.click();
    }
  };

  const WHOLE = /^(continue|next|submit|verify|confirm|ok|go|enter|proceed|unlock|authenticate|send|sign in|log in|weiter|best[äa]tigen|anmelden|absenden|suivant|continuer|valider|siguiente|continuar|enviar|avanti|volgende|次へ|確認|送信|ログイン)$/i;
  const isPlain = (text) => PLAIN.test(text) || WHOLE.test(text);
  /** All that a button is called: also what a style sheet or a picture adds, and what a screen reader is told instead. */
  const nameOf = (el) => {
    const parts = [tidy(says(el))];
    const add = (t, wrap = false) => { const u = tidy(t); if (/[\p{L}\d]/u.test(u) && !parts.join(" ").toLowerCase().includes(u.toLowerCase())) parts.push(wrap && parts[0] ? `(${u})` : u); };
    for (const e of [el, ...allBelow(el)]) {
      if (e instanceof HTMLElement) add(written(e, "::before")), add(written(e, "::after"));
      if (e instanceof HTMLImageElement) add(e.alt);
      if (e.localName === "title") add(e.textContent);
    }
    add(el.getAttribute("aria-label"), true);
    if (!parts.join("").trim()) add(el.title);
    return tidy(parts.join(" "));
  };
  /** Where a press sends what is in the form: the address, and whether the values would be put into it. */
  const goal = (button, form) => {
    const by = button?.type === "submit" || button?.type === "image" ? button : null;
    const link = button?.closest?.("a[href]");
    const how = (by?.getAttribute("formmethod") || form?.getAttribute("method") || "get").toLowerCase();
    const to = form && (by || !link) ? new URL(by?.getAttribute("formaction") || form.getAttribute("action") || location.href, document.baseURI) : link ? new URL(link.href, document.baseURI) : null;
    return { open: Boolean(form) && how !== "post" && how !== "dialog", to: to && /^https?:/.test(to.protocol) ? to.origin + to.pathname + to.search : "" };
  };

  const EYE = /^\W*(show|hide|view|reveal|toggle|see|display|unmask|anzeigen|einblenden|ausblenden|verbergen|afficher|masquer|voir|mostrar|ocultar|ver|exibir|mostra|nascondi|visualizza|tonen|toon|verberg|visa|vis|n[äa]yt[äa]|poka[żz]|zobrazit|показать|表示|显示|顯示|보기|표시)(?![\p{L}])|\b(anzeigen|einblenden|tonen)\W*$/iu;
  /**
   * Why the button that the agent named may not send on what is in this box, or "". Asked at every step: before the
   * phone rings, when something is typed, and for a page's own question. What agent-auth would press anyway is fine.
   */
  const unfit = (button, el) => {
    const own = around(el);
    const form = el.form;
    const submits = /^(submit|image)$/.test(button.type) && button.form === form && form;
    const text = nameOf(button);
    if (RISKY.test(text) || /^(post|reply|comment|publish)\b/i.test(text)) return "not_that";
    if (leaves(form, button) || (button.hasAttribute("formaction") && !below(form ?? document).includes(button))) return "elsewhere";
    if (button === own.button) return "";
    if (button.form && button.form !== form) return "other_form";
    // From elsewhere on the page only if there is none here.
    if (!button.form && (own.button || own.others.some((b) => b.type === "submit")) && !below(own.root).includes(button)) return "other_form";
    if (EYE.test(text) || (!/[\p{L}\d]/u.test(text) && !submits)) return "not_that";
    const sole = submits && [...form.elements].filter((b) => b.type === "submit" && isButton(b)).length === 1;
    if (sole && SIGN_IN.test(text) && !SIGN_UP.test(text)) return "";
    const rest = text.replace(/\bregistered\b|\b(save|update) (and|&|\+) /gi, "");
    if (!(sole && /^\W*(send|save|submit)\W*$/i.test(text)) && (NOT_THIS.test(rest) || TEXT.test(text) || WAYS.test(text) )) return "not_that";
    const { to } = goal(button, form);
    return to && new URL(to).origin !== origin ? "elsewhere" : "";
  };

  const asking = () => {
    const over = front();
    const scope = over ?? document.body;
    if (!scope) return null;
    const banners = over ? [] : everything.filter((e) => (e.matches("dialog, [role=dialog], [role=alertdialog], [aria-modal=true]") || /cookie|consent/i.test(`${e.id} ${e.getAttribute("class") ?? ""}`)) && shown(e) && e !== scope && aboutCookies(e));
    const here = over ? everything.filter((e) => holds(over, e)) : everything.filter((e) => !banners.some((b) => holds(b, e)));
    const apart = (el) => !over && Boolean(el.closest("nav, footer, [role=navigation], [role=search], [role=contentinfo]"));
    const isDate = (el) => el.type === "date";
    const mine = globalThis[TYPED] ?? new Set();
    const boxes = here.filter((el) => !apart(el) && ((inputs.includes(el) && (numeric(el) || el.type === "password" || isDate(el))) || (el instanceof HTMLSelectElement && !el.disabled && shown(el) && !/language|country|region|area.?code/i.test(hint(el)))));
    // The sign-in form itself, or one for a new password: neither is a question to pass on.
    if (password && boxes.includes(password)) return null;
    if (name?.sure && boxes.includes(name.el) && !name.el.value) return null;
    const heads = here.filter((e) => e.matches("h1, h2, h3, legend, [role=heading]") && shown(e) && !apart(e)).map((e) => tidy(e.innerText)).filter(Boolean);
    const about = [over?.getAttribute("aria-label"), over && named(over), ...heads.slice(0, 4)].filter(Boolean).join(" · ");
    const empty = (el) => (el instanceof HTMLSelectElement ? !el.selectedOptions[0] || blank(el.selectedOptions[0]) : !el.value) || typedInto(el);
    const other = (el) => OTHER.test(hint(el)) && !(/post|zip/.test(hint(el)) && STEP.test(`${about} ${tidy(scope.innerText).slice(0, 600)}`));
    const clear = boxes.filter((el) => empty(el) && !other(el));
    // All the empty ones of a form, or none: half an address would be sent on otherwise.
    const meantBoxes = Array.isArray(given.boxes) ? given.boxes.map((b) => point(`box:${b}`)) : [];
    const meantChoices = Array.isArray(given.choices) ? given.choices.map((c) => point(`press:${c}`)) : [];
    const helped = meantBoxes.length + meantChoices.length > 0 && [...meantBoxes, ...meantChoices].every((m) => m.el)
      && (!("button" in given) || Boolean(theirs && [...meantBoxes, ...meantChoices.filter((m) => /^(radio|checkbox)$/.test(m.el.type) || m.el.form)].every((m) => m.el === theirs || !unfit(theirs, m.el)) && !RISKY.test(nameOf(theirs)) && !EYE.test(nameOf(theirs))));
    // A box to tick is no choice by itself: it goes with the button that takes it.
    const toTick = helped && theirs ? meantChoices.map((m) => m.el).filter((el) => el.type === "checkbox") : [];
    if (toTick.length) meantChoices.splice(0, meantChoices.length, ...meantChoices.filter((m) => !toTick.includes(m.el)), ...(meantBoxes.length ? [] : [{ el: theirs }]));
    const open = helped ? boxes.filter((el) => meantBoxes.some((m) => m.el === el)) : boxes.filter((el) => empty(el) && (clear.includes(el) || (el.form && clear.some((o) => o.form === el.form))));
    const lists = open.filter((el) => el instanceof HTMLSelectElement);
    // One list and nothing to type is a choice; several, or one among boxes, are filled in like boxes.
    if (helped && open.length !== meantBoxes.length) return null;
    const list = !meantBoxes.length && lists.length === 1 && open.length === 1 && optionsOf(lists[0]).length <= 8 ? lists[0] : null;
    const typed = list ? [] : open;
    const row = typed.some((el) => el.maxLength === 1 || oneTime(el)) ? digitBoxes() : null;
    const spots = [...new Set(typed.map((el) => (row?.includes(el) ? row : el)))];

    // -- what could be pressed, by its name
    const drawn = (el) => el instanceof HTMLElement && !el.closest(PRESSABLE) && !el.matches("label, input, body, html") && !el.closest("label") && getComputedStyle(el).cursor === "pointer" && getComputedStyle(up(el) ?? el).cursor !== "pointer" && !below(el).some((x) => x.matches(`${PRESSABLE}, input, select`)) && shown(el);
    const ways = (text) => TEXT.test(text) || OTHER_WAY.test(text) || MASKED.test(text) || STEP.test(text) || WAYS.test(text);
    const usable = here
      .filter((el) => (helped ? meantChoices.some((m) => m.el === el) : !apart(el)) && (helped || (can(el) ? !opens(el) || (!el.matches("summary") && ways(nameOf(el))) : drawn(el))))
      .map((el) => ({ el, text: isRadio(el) ? words(el) : nameOf(el) }))
      .filter(({ text }) => /[\p{L}\d]/u.test(text) && text.length <= 1000 && !/^\W*(×|x)?\W*\(?(close|dismiss|schlie(ß|ss)en|fermer|cerrar|chiudi|sluiten|閉じる)\)?\W*$/i.test(text));
    const radios = usable.filter(({ el }) => isRadio(el));
    const plain = usable.filter(({ el, text }) => !isRadio(el) && (isButton(el) || !ASIDE.test(text)));
    const left = []; // named to the owner, so that they know of them; not theirs to choose here
    // One of several that say the same, as "Sign out" beside each device, belongs to what stands next to it.
    const allowed = ({ el, text }) => !RISKY.test(text) || (/^\W*(sign|log) ?(out|off)\W*$/i.test(text) && usable.some((o) => o.el !== el && o.text === text)) || (left.push(text), false);

    let parts = [];
    let send = null;
    let kind = "ways";
    /** Words that belong to one of several choices: in it, in its label, or in a row or card with only that one. */
    const ofAChoice = (e) => {
      for (let at = e; at && at !== scope; at = up(at)) {
        const held = usable.filter(({ el }) => holds(at, el) || holds(el, at) || [...(el.labels ?? [])].some((l) => holds(l, at)));
        if (held.length) return held.length === 1 && (usable.length > 1 || holds(held[0].el, e)) && !below(at).some((x) => x.matches("h1, h2"));
      }
      return false;
    };
    const waits = blocks(scope).filter(({ el: e, text }) => WAITING.test(text) && !apart(e) && !banners.some((b) => holds(b, e)) && !ofAChoice(e));
    // A number to match stands by itself, larger than what is around it; not one that counts down.
    const size = (e) => parseFloat(getComputedStyle(e).fontSize);
    const lone = here.filter((e) => /^(\d ?){1,6}$|^[A-Z\d]{1,4}$/.test(own(e)) && /\d/.test(own(e)) && shown(e) && !apart(e) && !e.closest("[role=timer]") && !usable.some(({ el }) => holds(el, e)) &&
      (!inline(e) || !calm(own(up(e) ?? e)).includes("#")));
    const number = lone.length ? lone.reduce((a, b) => (size(b) > size(a) ? b : a)) : null;
    const large = number && size(number) >= 1.3 * parseFloat(getComputedStyle(document.body).fontSize) && DEVICE.test(tidy(scope.innerText));
    if (spots.length) {
      kind = "question";
      send = placed([spots.at(-1)].flat().at(-1));
      if (!send.form && !send.button) return null;
      if (spots.length === 1 && !spots.flat().some((el) => notCode(el) || el instanceof HTMLSelectElement) && A_CODE.test(`${called([spots[0]].flat()[0])} ${heading()}`)) kind = "code";
      // Whatever else could be done instead of answering: another way, "Not now". On a page with much on it only the former.
      const beside = plain.filter(({ el, text }) => el !== send.button && (helped || !/^\W*(show|hide|reveal|clear|toggle|anzeigen|afficher|mostrar|表示)\b/i.test(text) && !(isButton(el) && (PLAIN.test(text) || ONWARD.test(text)))));
      parts = (beside.length <= 6 || helped ? beside : beside.filter(({ text }) => WAYS.test(text))).filter(allowed);
    } else if (radios.length || list) {
      const from = list ? optionsOf(list).map((o) => ({ el: list, option: o, text: tidy(o.text) })) : radios;
      parts = from.map(({ el, option, text }) => ({ el, option, text, go: helped && theirs ? theirs : sendsOnFrom(el) })).filter(allowed);
      if (parts.some(({ go }) => go && RISKY.test(nameOf(go)))) return null;
      parts.push(...plain.filter(({ el, text }) => (WAYS.test(text) || (helped && allowed({ el, text }))) && !parts.some((p) => p.go === el)));
    } else {
      if (waits.length || large) kind = "wait";
      if (helped) kind = "ways";
      // Something is still to be filled in that is not understood: its "Continue" is no way on.
      const missed = here.filter((e) => ((inputs.includes(e) && !e.value && !/checkbox|radio|hidden|submit|button|image/.test(e.type)) || (e instanceof HTMLTextAreaElement && !e.readOnly) || e.isContentEditable) && shown(e) && !apart(e));
      parts = plain.filter(({ el, text }) => helped || !(missed.length && isButton(el) && (PLAIN.test(text) || ONWARD.test(text)))).filter(allowed);
    }
    // All that the agent named, or nothing: what is refused here would otherwise go missing without a word.
    if (helped && meantChoices.some((m) => m.el !== send?.button && !parts.some((p) => p.el === m.el))) return null;
    // And what it did not name, so that the owner can see that there was more to choose from.
    if (helped) left.push(...here.filter((el) => can(el) && !apart(el) && el !== send?.button && !parts.some((p) => p.el === el || p.go === el)).map((el) => (isRadio(el) ? words(el) : nameOf(el))).filter((text) => /[\p{L}\d]/u.test(text) && !left.includes(text)));
    let more = parts.length > 8;
    const surplus = parts.slice(8).map((p) => p.text);
    // Boxes to tick that the agent named: each for itself or all, for the owner to say which.
    const toOffer = toTick.filter((e) => !e.checked || mine.has(e));
    const place = parts.findIndex((p) => p.el === theirs);
    if (toOffer.length && place >= 0) parts.splice(place, 1, ...[...toOffer.map((e) => [e]), ...(toOffer.length > 1 ? [toOffer] : [])].map((set) => ({ ...parts[place], toTick: set })));
    // "I accept", to be ticked before the button works: choosing the button here says yes to both, so its name says both.
    if (!spots.length) {
      for (const p of parts) {
        const { form } = p.go ?? p.el;
        const asked = p.toTick ?? [];
        if (!asked.length && (!form || (p.go ?? p.el).type !== "submit" || p.option)) continue;
        p.ticks = [...new Set([...asked, ...(form && !p.option ? form.elements : [])])].filter((e) => asked.includes(e) || (e.matches("input[type=checkbox]") && e.required && (!e.checked || mine.has(e)) && !e.disabled));
        if (p.ticks.length) p.text = `Tick “${p.ticks.map(tickSays).join("” and “")}”, then ${p.text}`;
      }
    }
    parts = parts.slice(0, 8);
    if (spots.length > 8 || (!parts.length && !spots.length && kind !== "wait")) return null;

    // -- the words around it
    // What stands with one choice only goes with it; the rest is what the page says to all of them.
    const cards = parts.map((p) => {
      if (p.option) return null;
      let card = p.el;
      for (let at = up(card); at && at !== scope && !parts.some((q) => q.el !== p.el && holds(at, q.el)) && !below(at).some((e) => /^(H[1-6]|LEGEND)$/.test(e.tagName)) && parts.length > 1; at = up(at)) card = at;
      return card;
    });
    /** The heading of the group a choice is in, where the choices are in more than one: "Call me", above a number. */
    const group = (p) => {
      for (let at = up(p.el); at && at !== up(scope); at = up(at)) {
        if (parts.every((q) => holds(at, q.el))) return "";
        const head = below(at).find((e) => e.matches("h1, h2, h3, h4, h5, h6, legend, [role=heading]") && shown(e)) ?? (at.matches("fieldset, [role=group], [role=radiogroup]") && (at.getAttribute("aria-label") || named(at)) ? at : null);
        if (head) return head === at ? tidy(at.getAttribute("aria-label") || named(at)) : tidy(head.innerText);
        const first = up(at)?.children;
        const prior = first && at.previousElementSibling;
        if (prior && !below(prior).concat(prior).some((x) => x.matches(PRESSABLE) || x.matches("input")) && tidy(prior.innerText) && tidy(prior.innerText).length <= 60) return tidy(prior.innerText);
      }
      return "";
    };
    const labels = new Set([...parts.flatMap((p) => [p.el, ...(p.el.labels ?? [])]), ...spots.flat().flatMap((el) => [...(el.labels ?? [])]), ...plain.map((p) => p.el), ...parts.map((p) => p.go).filter(Boolean)]);
    const taken = (e) => { for (let at = e; at; at = up(at)) if (labels.has(at) || cards.includes(at)) return true; return false; };
    const all = tidy(scope.innerText);
    const short = all.length <= 2500;
    const root = topic([spots[0] ?? parts[0]?.el ?? scope].flat()[0])?.root ?? scope;
    const lines = [];
    for (const { el: e, text } of blocks(scope)) {
      // What is dropped with a number in it could be a price, in words not known here: then the phone says that there is more.
      if ((banners.some((b) => holds(b, e)) || (apart(e) && !CONSENT.test(text))) && /\d/.test(text.replace(/\b(19|20)\d\d\b/g, ""))) more = true;
      if (e.closest("button") || banners.some((b) => holds(b, e)) || taken(e) || lines.includes(text) || (apart(e) && !CONSENT.test(text))) continue;
      if (short || holds(root, e) || CONSENT.test(text)) lines.push(text);
    }
    for (const e of here) if (e instanceof HTMLTextAreaElement && e.readOnly && shown(e) && tidy(e.value)) lines.push(tidy(e.value));
    // The names of the boxes are given with the boxes.
    const names = spots.flat().flatMap((el) => [...(el.labels ?? [])].map((l) => tidy(l.innerText))).filter(Boolean);
    const extra = [];
    const choices = parts.map((p, i) => {
      const go = p.go ? nameOf(p.go) : "";
      const twins = parts.some((q) => q !== p && q.text === p.text);
      const over = p.option ? "" : group(p);
      const text = twins && over && !p.text.includes(over) ? `${over}: ${p.text}` : p.text;
      const full = `${text}${go ? ` → ${go}` : ""}`;
      const beside = p.option ? [] : [label(p.el), described(p.el), over, ...(cards[i] === p.el ? [] : blocks(cards[i]).map((b) => b.text))].map(tidy);
      const said = [...new Set([...(full.length > 119 ? [full] : []), ...beside])].filter((t) => t && t !== p.text).join(" · ");
      if (full.length > 119 || said.length > 1000) more = true;
      p.beside = beside.join(" · ");
      return { id: `c${i}`, label: full.length > 119 ? `${full.slice(0, 118)}…` : full, says: said.slice(0, 1000) };
    });
    const fields = spots.map((at, i) => {
      const el = [at].flat()[0];
      const many = Array.isArray(at);
      const held = el instanceof HTMLSelectElement;
      const own = tidy(called(el) || (held && el.options[0] && blank(el.options[0]) ? el.options[0].text : "") || (spots.length === 1 ? (before(el)[0] ?? "") : "") || `Box ${i + 1}`) + (isDate(el) ? " (year-month-day, as 1990-12-31)" : "");
      if (own.length > 119) extra.push(own);
      if (held) {
        const from = optionsOf(el).map((o) => tidy(o.text));
        extra.push(`${own}: one of ${from.length > 14 ? `${from.slice(0, 3).join(", ")} … ${from.slice(-2).join(", ")}` : from.join(", ")}`);
      }
      const digits = many ? at.every((e) => e.inputMode === "numeric" || e.type === "tel" || e.type === "number") : el.inputMode === "numeric" || ["tel", "number"].includes(el.type) || (held && optionsOf(el).every((o) => /^\d+$/.test(tidy(o.text))));
      return { id: `i${i}`, label: own.length > 119 ? `${own.slice(0, 118)}…` : own, keyboard: digits ? "number" : "text", secret: el.type === "password", max_length: many ? at.length : el.maxLength > 0 && el.maxLength <= 64 ? el.maxLength : 64 };
    });
    // Several boxes of one name, in a table: then the column says which is which.
    fields.forEach((f, i) => {
      if (!fields.some((o, k) => k !== i && o.label === f.label)) return;
      const cell = [spots[i]].flat()[0].closest("td");
      const head = cell?.closest("table")?.rows[0]?.cells[cell.cellIndex];
      f.label = `${head && head !== cell && tidy(head.innerText) ? tidy(head.innerText).slice(0, 80) : f.label.slice(0, 100)} (${i + 1})`;
    });
    // All that is sent along with it, seen or not, and what has been left out.
    const button = send?.button ? nameOf(send.button) : "";
    if (RISKY.test(button)) return null;
    const along = new Set();
    for (const [form, near] of [[send?.form ?? null, send?.root], ...parts.map((p) => [p.go?.form ?? p.el.form ?? null, scope])]) {
      if (!spots.length && !form && kind === "wait") continue;
      for (const e of form ? form.elements : here.filter((e) => near && holds(near, e))) along.add(e);
    }
    const first = helped ? ["The agent, not agent-auth, pointed out what is to be filled in or chosen here.", ...(theirs ? [`Then this is pressed: ${nameOf(theirs)}`] : [])] : [];
    const unticked = [];
    for (const el of along) {
      if (!(el instanceof HTMLElement) || el.disabled || parts.some((p) => p.el === el || p.ticks?.includes(el)) || typedInto(el)) continue;
      const title = tidy(called(el)) || "a box without a name";
      if (el instanceof HTMLSelectElement) {
        if (el !== list && !spots.includes(el) && el.selectedOptions[0] && !blank(el.selectedOptions[0])) extra.push(`Already chosen: ${title}: ${tidy(el.selectedOptions[0].text).slice(0, 120)}`);
      } else if (el.matches("input[type=radio], [role=radio]")) {
        if (picked(el)) first.push(`Already chosen: ${words(el).slice(0, 300)}`);
      } else if (isTicked(el)) {
        if (trusts(el)) unticked.push(`Ticked by the page, and taken out before anything is sent: ${tickSays(el).slice(0, 300)}`);
        else first.push(`Already ticked: ${tickSays(el).slice(0, 300)}`);
      } else if (el.matches("input[type=checkbox], [role=checkbox]")) {
        if (el.required && spots.length) first.push(`Has to be ticked first, which is not done from here: ${tickSays(el).slice(0, 300)}`);
        else if (shown(el) && !el.required && !trusts(el)) first.push(`Not ticked: ${tickSays(el).slice(0, 300)}`);
      } else if ((el instanceof HTMLInputElement && !/^(hidden|submit|button|image|reset|file)$/.test(el.type)) || el instanceof HTMLTextAreaElement) {
        if (el.value && !(el instanceof HTMLTextAreaElement && el.readOnly)) extra.push(`Already filled in: ${title}: ${el.type === "password" ? "(hidden)" : tidy(el.value).slice(0, 200)}`);
      }
    }
    const goals = [...(send ? [goal(send.button, send.form)] : []), ...parts.map((p) => goal(p.go ?? p.el, (p.go ?? p.el).form ?? null))];
    const away = [...new Set(goals.map((g) => g.to).filter((t) => t && new URL(t).origin !== origin))];
    if (away.length) first.push(`This goes to another address: ${away.map((t) => t.split("?")[0]).join(", ").slice(0, 300)}`);
    // Words on what cannot be chosen, or that this cannot read, are not dropped without a sign.
    const known = new Set([...parts.flatMap((p) => [p.el, p.go]), send?.button]);
    for (const e of here) {
      if (!(e.matches(PRESSABLE) || drawn(e)) || known.has(e) || apart(e) || !shown(e) || isRadio(e)) continue;
      const text = nameOf(e);
      if ((CONSENT.test(text) || /\d/.test(text)) && !ASIDE.test(text)) left.push(text);
      else if (!text && isButton(e) && !spots.length) more = true;
    }
    if (window !== window.top || here.some((e) => (e.matches("iframe, object, embed") || (e.localName === "text" && e.closest("svg"))) && shown(e) && e.getBoundingClientRect().height > 8)) more = true;
    if (over && blocks(document.body).some(({ el: e, text }) => !holds(over, e) && COSTS.test(text))) more = true;
    if (surplus.length) extra.push(`More on the page than fits here: ${surplus.join(", ").slice(0, 300)}`);
    for (const text of new Set(left)) extra.push(`Also on the page, but not to be chosen here: ${text.slice(0, 200)}`);
    const plainly = !button || isPlain(button);
    const spoken = lines.map((t) => (names.includes(t) ? "" : t)).filter(Boolean).join("\n");
    const notes = [...(plainly ? [] : [`→ ${button}`]), ...first, ...unticked, ...extra].join("\n");
    const tail = notes.slice(0, 1400);
    if (notes.length > tail.length) more = true;
    const room = 2950 - tail.length;
    const ask = {
      kind, says: [spoken.length > room ? `${spoken.slice(0, room - 1)}…` : spoken, tail].filter(Boolean).join("\n"),
      choices, inputs: fields, show: kind === "wait" && number && (large || waits.length) ? own(number).replace(/ /g, "") : "", cut: more || spoken.length > room || !short,
    };
    // `body` leaves out the button's name, which may follow the choice. A clock that runs down is no change.
    const to = goals.map((g) => g.to).join(" ");
    const body = total([kind, calm(spoken), extra, first, left, parts.map((p) => calm(`${p.text} ${p.beside}`)), fields, ask.show, to]);
    const sum = total([body, choices.map((c) => [calm(c.label), calm(c.says)]), calm(button)]);

    // Unasked, only where what stands by it speaks of signing in: the headings, the names, the question right before it.
    const links = here.filter((e) => e.localName === "a" && shown(e)).length;
    const signedIn = !over && here.some((e) => can(e) && !parts.some((p) => holds(up(e) ?? e, p.el)) && /^\W*((sign|log) ?-?(out|off)|abmelden|ausloggen|d[ée]connexion|se d[ée]connecter|cerrar sesi[óo]n|sair|esci|uitloggen|afmelden|logga ut|log ud|logg ut|wyloguj( si[ęe])?|odhl[áa]sit( se)?|ログアウト|로그아웃|退出(登录)?)\W*$/i.test(tidy(says(e))));
    const mail = here.some((e) => can(e) && /^\W*(compose|reply( all)?|forward)\W*$/i.test(tidy(says(e))));
    const close = spots.length ? before([spots[0]].flat()[0]) : [];
    const near = [about, ...fields.map((f) => f.label), ...close, ...(heads.length ? [] : lines.slice(0, 2))].join(" · ");
    const onward = [...parts.map((p) => p.text), button].join(" · ");
    const personal = spots.length > 0 && spots.flat().every((el) => isAnswer(el) || el.type === "password") && plainly;
    const masked = kind === "ways" && parts.some((p) => MASKED.test(p.text) || /[•*·.]{2,}@|[•*]{2,}.{0,20}@/.test(p.text)); // in any language
    const step = masked || STEP.test(near) || A_CODE.test(near) || (kind === "ways" && ABOUT.test(lines.slice(0, 4).join(" ")) && ways(onward));
    const asked = kind === "wait" ? Boolean(ask.show) || waits.some(({ text }) => STEP.test(text) || /\blink\b|enlace|\blien\b|approve|\bapp\b|freigabe|approuve|notification|aprueb|承認/i.test(text)) && STEP.test(`${about} ${all}`) && !OTHER_BUSINESS.test(about) : step || personal;
    const likely = asked && all.length <= 4000 && (over !== null || links <= 15) && !signedIn && !mail && !spots.flat().some((el) => /newsletter/i.test(el.form?.innerText ?? "")) && !OTHER_BUSINESS.test(about) && !/\b(message|comment|reply|post|write|search|chat|subscribe)\b/i.test(`${fields.map((f) => f.label).join(" ")} ${button}`);
    const state = { words: calm(spoken).split("\n"), notes: [...first, ...extra, ...left].map(calm), names: [...fields.map((f) => f.label), ...choices.map((c) => c.label)].map(calm), cut: ask.cut };
    return { ask, sum, body, to, helped, seen: state, likely: likely || helped, toTick, parts, spots, send, button };
  };

  if (step === "ask") {
    const found = asking();
    return found && { ask: found.ask, seen: found.seen, holds: found.spots.flat().some((el) => typedInto(el) && el.value), helped: found.helped, button: found.button, sum: found.sum, body: found.body, to: found.to, likely: found.likely };
  }
  if (step === "pick") {
    // `what`: the page as the owner saw it (sum, and body for what may not change with the choice), the choice (id,
    // label), and how often it was tried to choose it.
    const found = asking();
    const at = Number(what.id.slice(1));
    const part = found?.parts[at];
    if (!part) return { changed: true };
    const button = !part.option && !isRadio(part.el);
    if (!what.tried) {
      if (found.sum !== what.sum) return { changed: true };
      untrust();
      const mine = (globalThis[TYPED] ??= new Set());
      for (const e of part.toTick ? found.toTick : []) if (e.checked && mine.has(e) && !part.ticks.includes(e)) e.click();
      for (const e of part.ticks ?? []) if (!e.checked) mine.add(e), e.click();
      if (button && !part.ticks?.length) return tap(part.el), { did: "pressed" };
    }
    const chosen = button || (part.option ? part.option.selected : picked(part.el));
    if (what.tried > 0 && chosen) {
      const go = button ? part.el : part.go;
      // Terms or a box that came with the choice, or another place to send it to: the owner has not seen those.
      if (found.body !== what.body) return { changed: true };
      // The button's name may change with the choice, to a plain one.
      if (calm(found.ask.choices[at].label) !== calm(what.label) && !(!button && what.label.includes(" → ") && go && isPlain(nameOf(go)))) return { changed: true };
      if (!go || go.disabled || go.getAttribute("aria-disabled") === "true") return { did: null };
      const { form } = go;
      if (form && go.type === "submit" && !form.hasAttribute("novalidate") && !HTMLFormElement.prototype.checkValidity.call(form)) return { did: null, blocked: true };
      return tap(go), { did: "pressed" };
    }
    if (what.tried > 3) return { did: null };
    if (chosen) return { did: "chosen" };
    if (part.option) {
      (globalThis[TYPED] ??= new Set()).add(part.el); // still the same question to asking()
      part.option.selected = true; // by the entry itself: two may share a value
      for (const type of ["input", "change"]) part.el.dispatchEvent(new Event(type, { bubbles: true, composed: true }));
    } else {
      const spots = [...(part.el.labels ?? []), part.el];
      tap(spots[Math.min(what.tried ?? 0, spots.length - 1)]);
    }
    return { did: "chosen" };
  }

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
      tap(el);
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
    const button = sendsOnFrom(el);
    const go = button ? says(button) : "";
    const offer = offerOf(el, text, button);
    // Once the option is chosen the button may change its name, as eBay's does: to a plain one, that is no news.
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

  /**
   * What the agent's names came to on this page: { wrong } with a reason for each that cannot be used, or the parts
   * as the page calls them, and whether agent-auth would have taken others. Null if it named none.
   */
  const pointedOut = () => {
    if (!["username", "password", "code", "button"].some((k) => k in given)) return null;
    const code = codeAt();
    const main = password ?? (name?.sure ? name.el : null) ?? code?.[0] ?? null;
    const wrong = { ...trouble };
    if (theirs && main) {
      const why = unfit(theirs, main);
      if (why) wrong.button = why;
    }
    if (main && !theirs && leaves(main.form, around(main).button)) wrong[password ? "password" : code ? "code" : "username"] = "elsewhere";
    if (signUp && password) wrong.password = "sign_up";
    if (name && password && name.el.form && password.form && name.el.form !== password.form && "username" in given) wrong.username = "other_form";
    const parts = [];
    const add = (what, el, text) => el && parts.push({ what, label: (text || "(no name on the page)").slice(0, 119) });
    if (name && (password || name.sure)) add("username", name.el, tidy(called(name.el)));
    add("password", password, password && tidy(called(password)));
    if (code && ("code" in given ? !trouble.code : !password && !name?.sure)) add("code", code[0], tidy(called(code[0]) || before(code[0])[0]));
    const go = main && (theirs ?? around(main).button);
    add("button", go, go && nameOf(go));
    const differs = Boolean(("password" in given && likeliest && password !== likeliest.el) || ("username" in given && guessedName && name && name.el !== guessedName.el) || (theirs && main && around(main).button && around(main).button !== theirs));
    return { wrong, parts, differs, any: ["username", "password", "code"].some((k) => k in given && !wrong[k]) };
  };

  /** Where the login or code typed here would go, if that is another address: the owner is to know. */
  const away = () => {
    const main = password ?? (name?.sure ? name.el : null) ?? codeAt()?.at(-1);
    return main ? leaves(main.form, theirs ?? around(main).button) : "";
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
      behind: !password && everything.some((el) => el.matches("input[type=password]") && !el.disabled && !shown(el)),
      code: Boolean(code && asksForCode(code)),
      sure: Boolean(code && (code.length > 1 || codeLike(code[0]))),
      texts: !code && !password && offersText(),
      broken: broken(),
      text: document.body?.innerText.trim().length ?? 0,
      sent: sent ? { ...sent } : null,
      pointed: pointedOut(),
      away: away(),
    };
  }

  if (step === "send") {
    // The answers are in. `what`: the page as the owner saw it (seen, button, to). It is read afresh: what came with
    // the typing, such as a price, has not been seen. A hint or a count of letters is no such thing.
    const report = globalThis[MINE];
    if (report?.how === "blocked") return { blocked: report.why };
    if (report?.how === "by itself") return { gone: true };
    // Nothing left of what was typed: the page has taken it and gone on.
    if (!inputs.some((el) => typedInto(el) && el.value) && !everything.some((el) => el instanceof HTMLSelectElement && typedInto(el) && shown(el))) return { gone: true };
    const found = asking();
    if (!found?.spots.length) return { changed: true };
    const { seen: now } = found;
    // "Looks good", "3/64": a few words without a number that agree to nothing, or a count.
    const idle = (t) => /^\W*\d+ ?(\/|of|von|de|sur|di) ?\d+\D{0,14}$/i.test(t) || (t.length <= 40 && !/\d/.test(t) && !CONSENT.test(t) && !RISKY.test(t));
    const same = (a, b) => a.length === b.length && a.every((t) => b.includes(t));
    const news = now.words.some((t) => !what.seen.words.includes(t) && !idle(t)) || !same(now.notes, what.seen.notes) || !same(now.names, what.seen.names) || (now.cut && !what.seen.cut);
    if (news || found.to !== what.to || (calm(found.button) !== calm(what.button) && !isPlain(found.button))) return { changed: true };
    const { button, form } = found.send;
    if (button && (button.disabled || button.getAttribute("aria-disabled") === "true")) return { asleep: true };
    if (form && !form.hasAttribute("novalidate") && !HTMLFormElement.prototype.checkValidity.call(form)) return { blocked: "incomplete" };
    setTimeout(() => (button ? click(button) : HTMLFormElement.prototype.requestSubmit.call(form)), 0);
    return { sent: true };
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
  if (step === "wipe") {
    // An answer is not left standing for whoever reads the page next.
    // Without a "change": some pages send the form on that.
    for (const el of everything) {
      if (!(el instanceof HTMLInputElement) || el.type === "checkbox" || !typedInto(el) || !el.value) continue;
      setter.call(el, "");
      el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    }
    return { wiped: true, why: globalThis[MINE]?.how === "blocked" ? globalThis[MINE].why : "" };
  }
  if (how.fields && how.submit) {
    // The agent's names, read once more: they still have to be fit for this, and at first to mean what the owner was shown.
    const now = pointedOut();
    const told = (parts) => parts.map((p) => `${p.what}: ${p.label}`).join("\n");
    if ((how.pointed && (!now || told(now.parts) !== told(how.pointed))) || (now && ["password", "code", "username", "button"].some((k) => now.wrong[k] && now.wrong[k] !== "none"))) return { filled: [], refused: "changed" };
  }
  // Only to an address that the owner was shown.
  if (how.submit && away() && away() !== how.away) return { filled: [], refused: "away" };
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
  if (what.answers) {
    const found = asking();
    if (!found || found.sum !== what.sum || !found.spots.length) return { filled: [], refused: "changed" };
    const values = found.spots.map((at, i) => {
      const value = what.answers[`i${i}`];
      if (typeof value !== "string" || value === "") return null;
      if (at instanceof HTMLSelectElement) return meant(at, value) ?? null;
      return at.type === "date" ? isoDate(value) : value;
    });
    if (values.includes(null)) return { filled: [], refused: found.spots.some((at, i) => values[i] === null && what.answers[`i${i}`]) ? "not_that" : "changed" };
    untrust();
    const mine = (globalThis[TYPED] ??= new Set());
    // The page may send it on by itself as it is typed: not into the address, and not to another place than was shown.
    const { form, button } = found.send;
    const report = (globalThis[MINE] = { how: "typed" });
    const to = goal(button, form).to;
    if (form) addEventListener("submit", (e) => {
      if (e.target !== form) return;
      if (report.how === "typed") report.how = "by itself";
      if (e.defaultPrevented) return;
      const now = goal(e.submitter ?? button, form);
      if (!now.open && now.to === to) return;
      e.preventDefault();
      Object.assign(report, { how: "blocked", why: now.open ? "address" : "changed" });
    });
    const names = (globalThis[NAMES] ??= new Set());
    // A script that sends the form as it is typed makes no such event: then at least not with the answer in the address.
    const method = form?.getAttribute("method");
    const open = goal(null, form).open;
    if (open) form.setAttribute("method", "post");
    found.spots.forEach((at, i) => {
      for (const el of [at].flat()) mine.add(el), names.add(nameKey(el));
      if (at instanceof HTMLSelectElement) {
        values[i].selected = true;
        for (const type of ["input", "change"]) at.dispatchEvent(new Event(type, { bubbles: true, composed: true }));
      } else if (Array.isArray(at) && at.length === values[i].length) at.forEach((el, k) => press(el, values[i][k]));
      else put([at].flat()[0], values[i]);
    });
    if (open) method === null ? form.removeAttribute("method") : form.setAttribute("method", method);
    return { filled: ["answer"], auto: Array.isArray(found.spots.at(-1)) };
  }
  if (what.code !== undefined) {
    const at = codeAt(what.code.length) ?? codeAt();
    // Sent on at once, a code in the wrong box could end up where others read it.
    if (at && (!how.submit || asksForCode(at))) {
      if (how.submit) {
        // Before typing: such pages send the code on in the very event of its last digit.
        at[0].form?.addEventListener("submit", leaving, { once: true });
        globalThis.navigation?.addEventListener("navigate", leaving, { once: true });
        untrust();
      }
      if (at.length > 1 && at.length === what.code.length) at.forEach((el, i) => press(el, what.code[i]));
      else put(at[0], what.code);
      filled.push("code");
      send ??= { field: at.at(-1), place: placed(at.at(-1)), code: true, auto: at.length > 1 || (oneTime(at[0]) && at[0].maxLength === what.code.length) };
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
  if (place.form && goal(place.button, place.form).open && filled.includes("password")) {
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
    if (filled.includes("password")) {
      // That was the eye beside the box: what was typed can be read now.
      const eye = setInterval(() => {
        // Also where the page drew a new box in its place.
        const open = below(document).filter((el) => el instanceof HTMLInputElement && el.type !== "password" && el.type !== "hidden" && el !== name?.el && el.value === what.password);
        if (!open.length) return;
        clearInterval(eye);
        for (const el of open) put(el, "");
        block("shown");
      }, 50);
      setTimeout(() => clearInterval(eye), LEFTOVER_MS);
    }
    if (button && !asleep) click(button);
    else if (form && !asleep) HTMLFormElement.prototype.requestSubmit.call(form); // as pressing Enter in the field would: the page's own checks run
    else block("asleep");
  };
  setTimeout(go, auto ? AUTO_MS : code ? SETTLE_MS : 0);
  setTimeout(wipe, LEFTOVER_MS);
  return { filled, submitted: true };
}

/** What a site keeps in this browser beside its cookies, to bring it to another window. */
export function readStorage(origin) {
  if (location.origin !== origin) return [];
  try {
    return Object.entries(localStorage);
  } catch {
    return []; // switched off
  }
}

/** Runs in the page's own world, which page.js's click() cannot press in: the one element that it marked. */
export function pressMarked(mark) {
  const find = (root) => {
    for (const el of root.querySelectorAll("*")) {
      if (el.getAttribute("data-agent-auth-press") === mark) return el;
      const inner = el.shadowRoot && find(el.shadowRoot);
      if (inner) return inner;
    }
    return null;
  };
  const el = find(document);
  el?.removeAttribute("data-agent-auth-press");
  setTimeout(() => el?.click(), 0);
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
