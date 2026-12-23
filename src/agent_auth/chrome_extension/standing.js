// Where a page that no longer asks for a password leaves its visitor: signed
// in, or in front of a second step. "It does not ask for a login" is not the
// same as "signed in": a site may take the password and then show a page with
// nothing to fill in, only "how shall we send you a code?".
//
// Runs in two places: in the person's Chrome (background.js injects it) and in
// the broker's own browser (auth/detect.py evaluates this same file). So it is
// one function that uses nothing outside itself. It reads the page and changes
// nothing.

/**
 * { second: the page is a question about a second step, and `wants` says which, in our words,
 *   leaves: it has a way to sign out (which pages halfway through a sign-in have too),
 *   full: it is a place to be, with things to do and to go to, not one question on an empty page,
 *   shut: it calls itself something unfinished, or has a question open over it, or is a notice,
 *   notice: beside its menu there are only a few words, and they put a condition or are in a language not known here,
 *   barred: it says that the way in is closed: locked, suspended. Nothing there is a step of a sign-in,
 *   foreign: its own words are in no language that this function reads,
 *   asks: there is something to fill in that is not a search, a newsletter or a message,
 *   signedIn: it is full, has what a signed-in page has, and nothing about it looks unfinished }.
 *
 * "signedIn" is the claim that does harm when it is wrong, so any doubt takes it
 * away. The caller then says that it does not know, and to look at the page.
 * Words alone cannot carry it: "Trust this device?", "Ihr Konto wurde gesperrt".
 * What such pages share, in any language, is that there is little else on them.
 */
export function standing() {
  const is = (el, selector) => Element.prototype.matches.call(el, selector); // a form's own field may be named "matches"
  const inside = (el) => globalThis.chrome?.dom?.openOrClosedShadowRoot?.(el) ?? el.shadowRoot;
  const below = (root, out = []) => {
    for (const el of root.querySelectorAll("*")) {
      if (!(el instanceof HTMLElement)) continue;
      out.push(el);
      const shadow = el instanceof HTMLFormElement ? null : inside(el);
      if (shadow) below(shadow, out);
    }
    return out;
  };
  const tidy = (text) => (text ?? "").replace(/\s+/g, " ").trim();
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  };
  const all = below(document).filter((el) => !(el instanceof HTMLFormElement));
  const CONTROL = "a, button, label, summary, option, input[type=submit], input[type=button], input[type=radio], [role=button], [role=link], [role=radio], [role=option], [role=menuitem]";
  const name = (el) => tidy([el.innerText || el.textContent, el.getAttribute("aria-label"), el.title, ["submit", "button"].includes(el.type) ? el.value : ""].filter(Boolean).join(" "));
  const controls = all.filter((el) => is(el, CONTROL)).map((el) => ({ el, text: name(el) })).filter(({ text }) => text && text.length <= 120);

  // What the page calls itself: its title, its headings, and text set as large as one. Not words somewhere in it.
  const large = (el) => el.childElementCount === 0 && !is(el, CONTROL) && el.textContent.length < 200 && tidy(el.textContent) && parseFloat(getComputedStyle(el).fontSize) >= 20;
  const headings = all
    .filter((el, i) => is(el, "h1, h2, h3, legend, [role=heading]") || (i < 3000 && large(el)))
    .filter(shown)
    .map((el) => tidy(el.innerText))
    .filter((t) => t && t.length <= 160);
  const called = [tidy(document.title), ...headings];

  const VERIFY =
    /\bverify (your identity|it.?s you|that it.?s you|your (account|sign.?in|login))\b|\b(identity|sign.?in|login|account) verification\b|\b(confirm|prove|make sure) (that )?it.?s (really )?you\b|\bconfirm your identity\b|\b(two|2|multi).?(step|factor)\b|\b(extra|additional) (security|verification)\b|\bsecurity (check|code)\b|\b(verification|one.?time|authentication) (code|pass|method)|\bsecond (step|factor)\b|\bhow (would|do|should|shall) (you|we)\b.*\bcode\b/i;
  // An offer to turn a second step on comes to someone who is signed in.
  const SETUP = /\b(set ?up|turn on|enable|add|protect|enrol?l?|manage|settings)\b/i;
  const says = called.some((t) => VERIFY.test(t) && !SETUP.test(t)) && !headings.some((t) => VERIFY.test(t) && SETUP.test(t));
  // A way to have a code sent, or to answer in some other place.
  const WAY = /^(text|sms|e-?mail|(phone )?call|send|get|receive|use)\b.*\b(text|sms|e-?mail|phone|mobile|call|code|app|key|authenticator|passcode|passkey)\b|\b(to|on|by|via) (my |your )?(phone|mobile|e-?mail|text|sms)\b|^(text( message)?|sms|e-?mail|phone call|authenticator( app)?)$|[*•·xX…]{2,}\W*\w{0,3}@|[*•·xX…]{2,}\W*\d{2,4}\b/i;
  const NOT = /\b(us|support|help|newsletter|updates|privacy|terms|download)\b/i;
  const ways = says && controls.some(({ el, text }) => (is(el, "input[type=radio], [role=radio], option") || shown(el)) && WAY.test(text) && !NOT.test(text));
  const box = all.some((el) => is(el, "input:not([type]), input[type=text], input[type=tel], input[type=number], input[type=password]") && shown(el) && !/search/i.test(`${el.name} ${el.id} ${el.placeholder}`));
  const title = called.join(" | ");
  const wants = ways
    ? "to know how to send the user a code, or another way to confirm it is them"
    : /\b(security|secret|challenge) questions?\b/i.test(title) && !SETUP.test(title) && box
      ? "an answer to a security question"
      : /\b(check|confirm|verify) (it |this |your )?(by |via |in your )?(e-?mail|inbox)\b/i.test(title) && !box && /\blink\b/i.test(tidy(document.body?.innerText).slice(0, 6000))
        ? "the user to open a link it sent by e-mail"
        : "";
  const second = wants !== "";

  // Often folded away in a menu, so these need not be in sight.
  const OUT = /^(sign|log)[ -]?(out|off)\b|\b(sign|log)[ -]?(out|off)$/i;
  const leaves = controls.some(({ text }) => OUT.test(text)) || all.some((el) => el instanceof HTMLAnchorElement && /\/(sign|log)[-_]?(out|off)\b/i.test(el.pathname));
  const MINE = /^((open |your |my )?(account|profile|user|avatar) menu|(my|your|view|edit) (profile|account|dashboard|inbox|orders)|inbox|dashboard)$/i;
  const mine = controls.some(({ text }) => MINE.test(text));

  // What takes the claim away. A page can be reached with the password and still be shut: locked, expired, wanting one thing more.
  const UNFINISHED =
    /verif|confirm|authenti|two.?(step|factor)|\b[2m]fa\b|multi.?factor|security (key|check|code|question|alert)|passkey|approv|\block(ed|out)\b|suspend|disabled|deactivat|restricted|blocked|expire|denied|not (allowed|authori[sz]ed|available)|unable|problem|\berror\b|went wrong|fail|try again|(one|another|last|next|more) step|almost|before (you|we)|to continue|required|(update|change|reset|choose|create|new) (a |your )*(new )?password|date of birth|birthday|sign.?in\b|log.?in\b|(accept|agree|updated|our) .*(terms|policy|conditions)/i;
  const firsts = all.filter((el) => is(el, "h1") && shown(el)).map((el) => tidy(el.innerText));
  const over = all.some((el) => is(el, "dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true]") && shown(el));
  // A site may keep its whole menu around "your access is on hold". What the page itself says, without its links and its frame.
  const FRAME = "nav, header, footer, aside, [role=navigation], [role=banner], [role=contentinfo]";
  const own = all.filter((el) => !el.closest(`${CONTROL}, ${FRAME}, script, style, noscript`));
  const words = tidy(own.flatMap((el) => [...el.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE && n.data.trim() && shown(el)).map((n) => n.data)).join(" "));
  const HELD = /\bon hold\b|\b(before|until|unless|once) (you|we|your|this|it)\b|\b(in order )?to (continue|proceed|go on|regain)\b|\b(choose|select|pick|enter|confirm|complete|provide|answer) .{0,80}\b(code|identity|access|account|sign.?in)\b|\b(locked|suspended|blocked|expired|deactivated|disabled|frozen|paused)\b|\bnot (allowed|authori[sz]ed|available)\b|\b(call|contact|visit) .{0,60}\b(open|unlock|restore|reactivate|access)/i;
  const spoken = tidy([words, ...controls.filter(({ el }) => is(el, "label, button, input") && !el.closest(FRAME) && shown(el)).map(({ text }) => text)].join(" "));
  const foreign = spoken.split(" ").length + spoken.replace(/[\x00-\u024f]/g, "").length >= 4 && !/(?<!\p{L})(the|you|your|is|are|to|and|of|we|no|not|for|in|new|my|what|where|when|which|how|with|this|next)(?!\p{L})/iu.test(spoken);
  const notice = words.length < 400 && (HELD.test(words) || foreign);
  const barred = [...called.slice(0, 9), words].some((t) => /\b(locked|suspended|blocked|deactivated|disabled|frozen|gesperrt|bloqu\w+|blocat\w*|zablokowan\w*)\b/i.test(t));
  const shut = over || notice || [...called.slice(0, 9), ...firsts].some((t) => UNFINISHED.test(t));
  // Links to help, terms and languages are on every page, and usually at its foot.
  const ASIDE = /help|support|contact|privacy|terms|legal|cookie|language|imprint|^(home|back|cancel|continue|next|ok|yes|no|not now|skip|close|learn more)$/i;
  const places = new Set(controls.filter(({ el, text }) => is(el, "a, button, [role=link], [role=button], [role=menuitem]") && !el.closest("footer, [role=contentinfo]") && !ASIDE.test(text) && !OUT.test(text) && shown(el)).map(({ text }) => text));
  const full = places.size >= 5;
  const invites = controls.some(({ el, text }) => /^(sign|log)[ -]?in\b/i.test(text) && shown(el));
  // Something to answer that is not a search, a newsletter or a message to write.
  const asks = all.some(
    (el) =>
      is(el, "input:not([type]), input[type=text], input[type=password], input[type=tel], input[type=number], input[type=date], input[type=email]") &&
      shown(el) &&
      !el.closest("footer, header, nav, [role=search], [role=contentinfo]") &&
      !/search|find|\bq\b|query|newsletter|subscribe|message|comment|reply|write|note/i.test([el.name, el.id, el.placeholder, el.getAttribute("aria-label"), el.getAttribute("role")].join(" ")),
  );
  return { second, wants, leaves, full, shut, notice, barred, foreign, asks, signedIn: full && (leaves || mine) && !second && !shut && !invites && !asks };
}
