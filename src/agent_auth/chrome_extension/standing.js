// Where a page that no longer asks for a password leaves its visitor: signed
// in, or in front of a second step. "It does not ask for a login" is not the
// same as "signed in": a site may take the password and then show a page with
// nothing to fill in, only "how shall we send you a code?".
//
// Runs in two places: in the person's Chrome (background.js injects it) and in
// the broker's own browser (auth/detect.py evaluates this same file). So it is
// one function that uses nothing outside itself. It reads the page and changes
// nothing.

/** { second: a second step is asked for (and `wants`, which kind, in our words), signedIn: something only a signed-in page has }. Both false: it does not say. */
export function standing() {
  const inside = (el) => globalThis.chrome?.dom?.openOrClosedShadowRoot?.(el) ?? el.shadowRoot;
  const below = (root, out = []) => {
    for (const el of root.children ?? []) {
      out.push(el);
      const shadow = el instanceof HTMLElement ? inside(el) : null;
      if (shadow) below(shadow, out);
      below(el, out);
    }
    return out;
  };
  const tidy = (text) => (text ?? "").replace(/\s+/g, " ").trim();
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  };
  const all = below(document).filter((el) => el instanceof HTMLElement);
  const CONTROL = "a, button, label, summary, input[type=submit], input[type=button], input[type=radio], [role=button], [role=link], [role=radio], [role=option], [role=menuitem]";
  const name = (el) => tidy([el.innerText || el.textContent, el.getAttribute("aria-label"), el.title, ["submit", "button"].includes(el.type) ? el.value : ""].filter(Boolean).join(" "));
  const controls = all.filter((el) => el.matches(CONTROL)).map((el) => ({ el, text: name(el) })).filter(({ text }) => text && text.length <= 120);

  // What the page calls itself, and not words somewhere in it: a signed-in page may well talk about verifying things.
  const VERIFY =
    /\bverify (your identity|it.?s you|that it.?s you|your (account|sign.?in|login))\b|\b(identity|sign.?in|login|account) verification\b|\b(confirm|prove|make sure) (that )?it.?s (really )?you\b|\bconfirm your identity\b|\b(two|2|multi).?(step|factor)\b|\b(extra|additional) (security|verification)\b|\bsecurity (check|code)\b|\b(verification|one.?time|authentication) (code|pass)|\bsecond (step|factor)\b|\bhow (would|do|should|shall) (you|we)\b.*\bcode\b/i;
  const headings = all.filter((el) => el.matches("h1, h2, h3, legend, [role=heading]") && shown(el)).map((el) => tidy(el.innerText)).filter((t) => t.length <= 160);
  const says = [tidy(document.title), ...headings].some((t) => VERIFY.test(t));
  // A way to have a code sent, or to answer in some other place.
  const WAY = /^(text|sms|e-?mail|(phone )?call|send|get|receive|use)\b.*\b(text|sms|e-?mail|phone|mobile|call|code|app|key|authenticator|passcode)\b|\b(to|on|by|via) (my |your )?(phone|mobile|e-?mail|text|sms)\b|^(text( message)?|sms|e-?mail|phone call|authenticator( app)?)$|[*•·xX…]{2,}\W*\w{0,3}@|[*•·xX…]{2,}\W*\d{2,4}\b/i;
  const NOT = /\b(us|support|help|newsletter|updates|privacy|terms|download)\b/i;
  const ways = controls.filter(({ el, text }) => (el.matches("input[type=radio], [role=radio]") || shown(el)) && WAY.test(text) && !NOT.test(text));
  // An offer to turn a second step on comes to someone who is signed in.
  const setup = headings.some((t) => /\b(set ?up|turn on|enable|add|protect|enrol?l?|manage|settings)\b/i.test(t));
  const text = tidy(document.body?.innerText).slice(0, 6000);
  const box = all.some((el) => el.matches("input[type=text], input[type=tel], input[type=number], input[type=password], input:not([type])") && shown(el) && !/search/i.test(`${el.name} ${el.id} ${el.placeholder}`));
  const title = [tidy(document.title), ...headings].join(" | ");
  const wants = setup
    ? ""
    : /\b(security|secret|challenge) questions?\b/i.test(title) && box
      ? "an answer to a security question"
      : /\bcheck your (e-?mail|inbox)\b|\bconfirm (it |this )?(by|via|in your) e-?mail\b/i.test(title) && !box && /\blink\b/i.test(text)
        ? "the user to open a link it sent by e-mail"
        : says && ways.length > 0
          ? "to know how to send the user a code, or another way to confirm it is them"
          : "";
  const second = wants !== "";

  // Often folded away in a menu, so these need not be in sight.
  const OUT = /^(sign|log)[ -]?(out|off)\b|\b(sign|log)[ -]?(out|off)$/i;
  const leaves = controls.some(({ text }) => OUT.test(text)) || all.some((el) => el instanceof HTMLAnchorElement && /\/(sign|log)[-_]?(out|off)\b/i.test(el.pathname));
  const MINE = /\b(account|profile|user|avatar) menu\b|\b(my|your|view|edit) (profile|account|dashboard|inbox|orders)\b|^(inbox|dashboard)\b/i;
  const mine = controls.some(({ text }) => MINE.test(text));
  const greets = [...headings, tidy(document.title)].some((t) => /^(welcome( back)?|hello|hi|good (morning|afternoon|evening))\b(?!.*\b(sign|log).?in\b)/i.test(t));
  return { second, wants, signedIn: !second && (leaves || mine || greets) };
}
