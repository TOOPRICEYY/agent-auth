"""Send a filled-in step of a sign-in on, the way a person would: with its button.

Enter is not enough. In a form it presses the form's *first* submit button,
which on real pages can be "Show password" or "Continue with Google"; and in a
page with no form at all, which single-page apps often are, it does nothing
unless the page listens for it. So the button that reads like "sign in" or
"next", nearest to the field, is pressed, and Enter is what is left when there
is none. The Chrome extension follows the same rule (chrome_extension/page.js).
"""

from __future__ import annotations

from typing import Any

BUTTON_WAKES_MS = 1500  # pages grey the button out until they have noticed the fields are full

# Marks the button and says whether there is one. Runs on the field itself.
_FIND = r"""(field) => {
  const SIGN_IN = /\b(sign|log)[\s-]?(me\s)?(in|on)\b|anmelden|einloggen|connexion|se connecter|iniciar sesi|acceder|entrar|accedi|inloggen/i;
  const ONWARD = /^(continue|next|submit|verify|confirm|go|enter|proceed|unlock|authenticate|weiter|suivant|continuer|siguiente|continuar|avanti|volgende)\b/i;
  const NOT_THIS = /show|hide|toggle|reveal|visib|clear|forg[eo]t|reset|trouble|sign[\s-]?up|regist|create|join|subscri|search|\b(with|using|via|mit|avec|con)\b.*(google|apple|facebook|microsoft|github|twitter|linkedin|amazon|okta)|^(google|apple|facebook|microsoft|github|twitter|x|linkedin|amazon)$|\bsso\b|single sign|passkey|security key|\bqr\b|cancel|\bback\b|resend|send|help|another|different|other|\bsms\b|text me|e-?mail me|menu|close|save|update/i;
  const SELECTOR = "button, input[type=submit], input[type=button], input[type=image], [role=button]";
  const worth = (el) => {
    const box = el.getBoundingClientRect();
    if (!box.width || !box.height || getComputedStyle(el).visibility === "hidden") return 0;
    const text = (el.innerText?.trim() || el.value || el.getAttribute("aria-label") || document.getElementById(el.getAttribute("aria-labelledby"))?.textContent || el.title || "").trim();
    if (NOT_THIS.test(text)) return 0;
    return (SIGN_IN.test(text) ? 4 : ONWARD.test(text) ? 3 : 0) + (el.type === "submit" || el.type === "image" ? 1 : 0);
  };
  const best = (root, least) => [...root.querySelectorAll(SELECTOR), ...(root.shadowRoot?.querySelectorAll(SELECTOR) ?? [])]
    .reduce((a, b) => (worth(b) >= least && worth(b) > (a ? worth(a) : 0) ? b : a), null);
  let button = null;
  const form = field.form;
  if (form) button = best(form, 1);
  // Outside a form a button has to say what it does. Some forms have theirs outside them, as dialogs do.
  if (!form || (!button && !form.querySelector("button:not([type=button]):not([type=reset]), input[type=submit]")))
    for (let n = form ?? field; n && !button; n = n.parentElement ?? n.getRootNode()?.host ?? null) button = best(n, 3);
  document.querySelectorAll("[data-agent-auth-send]").forEach((el) => el.removeAttribute("data-agent-auth-send"));
  button?.setAttribute("data-agent-auth-send", "");
  return Boolean(button);
}"""


async def send(page: Any, field: Any) -> None:
    """`field` is the locator that was just filled."""
    try:
        if await field.evaluate(_FIND):
            await page.locator("[data-agent-auth-send]").first.click(timeout=BUTTON_WAKES_MS)
            return
    except Exception:  # covered, still greyed out, or gone: try the keyboard
        pass
    if await field.count():
        await field.press("Enter")
