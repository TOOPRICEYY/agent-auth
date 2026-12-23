// The buttons on agent-auth's own page (agent_auth/approvals/ask_page.py), for
// an agent that has nothing but this browser: it can open a page and click.
//
// Chrome runs this file there and nowhere else, in a world of its own that no
// page's script can reach; the page has no script anyway. It shows what
// background.js tells it and passes on what is pressed. It draws nothing until
// background.js has confirmed that this address is agent-auth's: something else
// on this computer could answer at the same path on another port.
//
// Everything is built with textContent, never innerHTML.

if (window.top === window) {
  let port = null;
  let waiting = null; // what was asked, while the phone has it
  const kept = {}; // what was typed into this page's boxes, for the next try

  const el = (tag, props = {}, ...children) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
  };

  const main = el("main");
  const said = el("p", { id: "status" });
  said.setAttribute("role", "status");

  function draw() {
    if (main.isConnected) return;
    document.body.replaceChildren(
      el("h1", { textContent: "Sign in with agent-auth" }),
      el("p", {
        className: "muted",
        textContent:
          "Sign this Chrome in to a site that is open in another tab. The user approves each request on their phone. No password is put into any open tab.",
      }),
      said,
      main,
    );
  }

  function say(text, className = "") {
    said.textContent = text;
    said.className = className;
  }

  function tell(message) {
    try {
      if (!port) {
        port = chrome.runtime.connect({ name: "ask-page" });
        port.onMessage.addListener(heard);
        port.onDisconnect.addListener(() => {
          void chrome.runtime.lastError;
          port = null;
          if (!waiting) return;
          waiting = null;
          say("The connection to agent-auth was lost, and the request was taken back. Look at the site's tab, then load this page again.", "warn");
          main.replaceChildren();
        });
      }
      port.postMessage(message);
    } catch {
      // This extension was reloaded or removed after the page was opened.
      say("Load this page again: the agent-auth extension was updated.", "warn");
      main.replaceChildren(); // the old buttons do nothing any more
    }
  }

  const button = (text, onClick, quiet = false) => {
    const b = el("button", { type: "button", textContent: text, className: quiet ? "quiet" : "" });
    b.addEventListener("click", onClick);
    return b;
  };

  const lookAgain = () => button("Look again at the open tabs", () => tell({ type: "look" }), true);

  function ask(what) {
    waiting = { ...what };
    say(`Asking for ${what.origin} as “${what.account}”…`);
    main.replaceChildren();
    tell({ type: "ask", ...what });
  }

  /** Several pages of the site have a sign-in form, and another website can have opened one of them. */
  function choose(pages, what) {
    say(`Several pages of ${what.origin} with a sign-in form are open. Choose the one you opened yourself: another website may have opened the other. The phone shows the one you choose. It has not been asked yet.`, "warn");
    main.replaceChildren(...pages.map((page) => el("div", { className: "row" }, button(`Sign in on the page ${page}`, () => ask({ ...what, page })))), lookAgain());
  }

  function sites(list) {
    if (list.length === 0) {
      return main.replaceChildren(
        el("p", { textContent: "No open tab is on a site that can be signed in to from here. Open the site's sign-in page in another tab, then look again." }),
        el("p", {
          className: "muted",
          textContent:
            "If it is open already, one of these is missing: a login stored for that exact address, the user's permission for this extension to act there (its options page, under Let the agent ask), or a login that works without typing a password into the page.",
        }),
        lookAgain(),
      );
    }
    const box = (id, text, props = {}) => {
      const input = el(props.rows ? "textarea" : "input", { id, maxLength: 200, autocomplete: "off", value: kept[id] ?? "", ...props });
      input.addEventListener("input", () => (kept[id] = input.value));
      return [el("label", { textContent: text, htmlFor: id }), input];
    };
    const typed = (id) => (kept[id] ?? "").trim();
    /** What was pointed out for this kind of request, as the agent's own tool takes it. Names of things, never a value. */
    const fields = (way) => {
      const button = typed("button-name");
      const choices = typed("choices").split("\n").map((c) => c.trim()).filter(Boolean);
      const named = way === "step"
        ? { ...(choices.length ? { choices } : {}) }
        : { ...(typed("username-box") ? { username: typed("username-box") } : {}), ...(typed("password-box") ? { password: typed("password-box") } : {}) };
      if (button && (way !== "step" || choices.length)) named.button = button;
      return way !== "passkey" && Object.keys(named).length ? JSON.stringify(named) : "";
    };
    const cards = list.map(({ origin, accounts }) => {
      const card = el("section", { className: "account" }, el("h2", { textContent: origin }));
      for (const { label: account, how } of accounts) {
        const row = el("div", { className: "row" });
        const press = (way) => () => ask({ origin, account, how: way, reason: typed("reason"), fields: fields(way) });
        if (how.includes("session")) row.append(button(`Sign in to ${origin} as ${account}`, press("session")));
        if (how.includes("passkey")) row.append(button(`Use the passkey for ${origin} as ${account}`, press("passkey"), how.includes("session")));
        if (how.includes("step")) row.append(button(`Pass on what ${origin} asks now, for ${account}`, press("step"), true));
        card.append(row);
      }
      return card;
    });
    const missing = el("p", {
      className: "muted",
      textContent: "Only sites open in this Chrome are listed. If the one you want is missing, open its sign-in page in another tab, then look again.",
    });
    const passOn = list.some((s) => s.accounts.some((a) => a.how.includes("step")));
    const naming = el(
      "section",
      { className: "account" },
      el("h2", { textContent: "If a page is unusual: say what you mean on it" }),
      el("p", {
        className: "muted",
        textContent:
          "Optional. Each is the exact visible name, or a CSS selector, of one thing on the site's page as it is now. Never type a username, a password or a code here. What cannot be used is said before the phone is asked.",
      }),
      ...box("username-box", "Name of the box for the username"),
      ...box("password-box", "Name of the box for the password (leave empty if the page asks for the username alone first)"),
      ...box("button-name", "Name of the button that sends it on"),
      ...(passOn ? box("choices", "To pass on a question: the names of all its choices, one on each line", { rows: 4, maxLength: 2400 }) : []),
    );
    const aboutSteps = passOn
      ? [el("p", {
          className: "muted",
          textContent:
            "“Sign in” also puts whatever the site asks after the password to the user: a code, a question, a number to match. “Pass on” is for a tab that already shows a choice or waits for something, such as new terms: the user sees the page's words on their phone and chooses there. Nothing can be typed into an open tab from here.",
        })]
      : [];
    main.replaceChildren(...box("reason", "Why, in one sentence (shown on the phone, optional)", { placeholder: "Reading this month's invoices" }), ...cards, ...aboutSteps, missing, lookAgain(), naming);
  }

  function heard(message) {
    draw();
    if (message.type === "sites") {
      if (!waiting) sites(message.sites);
    } else if (message.type === "choose" && waiting) {
      const what = waiting;
      waiting = null;
      choose(message.pages, what);
    } else if (message.type === "problem") {
      waiting = null;
      say(message.detail, "warn");
      main.replaceChildren(lookAgain());
    } else if (message.type === "asked" && waiting) {
      waiting.account = message.account;
      // Not "waiting for the phone": this is also shown while the site is looked at before, and while it signs in after.
      const where = message.privately ? " This site turns agent-auth's own browser away, so it signs in in a private window that agent-auth opened. That closes by itself; leave it alone." : "";
      say(waiting.how === "step"
        ? `Waiting for the user to choose on their phone what ${waiting.origin} asks. Nothing has to be done here. Keep this page open: closing it takes the request back.`
        : `Waiting for the sign-in to ${waiting.origin} as “${waiting.account}” to finish.${where} The user is asked on their phone, also for whatever else the site wants: a code, a question, a choice. Nothing has to be done here. Keep this page open: closing it takes the request back.`);
      main.replaceChildren(
        ...(message.code
          ? [el("p", { className: "muted", textContent: "The question on the phone shows these digits. They change with each question:" }), el("p", { className: "code", textContent: message.code })]
          : []),
        button("Take the request back", () => tell({ type: "cancel" }), true),
      );
    } else if (message.type === "ended") {
      const was = waiting;
      waiting = null;
      const good = ["signed_in", "filled"].includes(message.status);
      const how = message.status.replaceAll("_", " ");
      say(`${was ? `${was.origin}: ` : ""}${how}. ${message.detail}`, good ? "" : "warn");
      main.replaceChildren(lookAgain());
    }
  }

  // Tabs may have been opened since. Not while a request is out, nor over a result nobody has read yet.
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !waiting && !said.textContent) tell({ type: "look" });
  });
  tell({ type: "look" });
}
