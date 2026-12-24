// The menu under the toolbar button. It shows and asks; background.js does
// the work. Everything here is built with textContent, never innerHTML:
// account labels come from the vault and site names from the tab.

import { showSwitch } from "./private_window.js";

const main = document.getElementById("main");
const siteLine = document.getElementById("site");
let tabId = null;
let timer = null;

const send = (message) => chrome.runtime.sendMessage({ ...message, tabId });

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function show(...nodes) {
  main.replaceChildren(...nodes);
}

function waiting(job) {
  show(
    el("p", {
      className: job.agent ? "warn" : "",
      textContent: job.agent
        ? `The agent asked to ${job.session ? "sign this browser in as" : "fill"} “${job.account}” here. Approve on your phone only if you expected that.`
        : `Approve on your phone to fill “${job.account}”.`,
    }),
    el("p", { className: "muted", textContent: "Your phone should show these digits. If it shows others, deny." }),
    el("p", { className: "code", textContent: job.code }),
    ...(job.session
      ? [el("p", { className: "muted", textContent: "After you approve, agent-auth signs in in its own browser and hands the session to this one. That can take up to a minute; this tab moves on by itself." })]
      : []),
    el("p", { className: "muted", textContent: "First time with this browser? Your phone will ask to scan its code: use “Link your phone” below." }),
  );
  clearTimeout(timer);
  timer = setTimeout(refresh, 700);
}

function button(text, onClick, quiet = false) {
  const b = el("button", { textContent: text, className: quiet ? "quiet" : "" });
  b.addEventListener("click", onClick);
  return b;
}

async function ask(account, methods) {
  const started = await send({ type: "fill", account, methods });
  if (started?.error) return show(el("p", { className: "warn", textContent: started.error }));
  refresh();
}

async function useHeld() {
  const result = await send({ type: "fillHeld" });
  show(el("p", { className: result?.error ? "warn" : "", textContent: result?.error ?? result?.detail ?? "" }));
}

function accounts(state) {
  const nodes = [];
  if (state.held) {
    const what = state.held.what.join(" and ");
    nodes.push(
      el(
        "div",
        { className: "account" },
        el("div", { className: "label", textContent: `Already approved: the ${what}` }),
        el("div", { className: "row" }, button(`Fill the ${what}`, useHeld)),
        el("div", { className: "muted", textContent: `Ready for ${Math.max(1, Math.round(state.held.ms / 1000))} more seconds.` }),
      ),
    );
  }
  if (state.error) return [...nodes, el("p", { className: "warn", textContent: state.error })];
  if (!state.enabled) return [...nodes, el("p", { className: "muted", textContent: state.detail ?? "Filling is off for this site." })];
  if (state.accounts.length === 0) {
    nodes.push(el("p", { className: "muted", textContent: "No login is stored for this exact site. Add one in the agent-auth app (Accounts), or with: agent-auth vault add" }));
  }
  for (const account of state.accounts) {
    const has = (m) => account.methods.includes(m);
    const row = el("div", { className: "row" });
    // One approval covers the password and the authenticator code together,
    // so a sign-in that asks for both rings the phone once.
    if (has("password")) row.append(button("Fill login", () => ask(account.label, has("totp") ? ["password", "totp"] : ["password"])));
    if (has("totp")) row.append(button("Authenticator code", () => ask(account.label, ["totp"]), has("password")));
    if (has("otp")) row.append(button("Code from my phone", () => ask(account.label, ["otp"]), true));
    nodes.push(el("div", { className: "account" }, el("div", { className: "label", textContent: account.label }), row));
  }
  return nodes;
}

async function refresh() {
  const quick = await send({ type: "progress" });
  siteLine.textContent = quick?.site ?? "";
  if (!quick?.site) return show(el("p", { className: "muted", textContent: "Nothing is filled on this kind of page. Open the site's sign-in page (https) first." }));
  if (quick.job?.status === "waiting") return waiting(quick.job);
  const outcome = quick.job ? el("p", { className: quick.job.status === "failed" ? "warn" : "", textContent: quick.job.detail }) : null;
  if (quick.job) await send({ type: "seen" });
  const state = await send({ type: "state" });
  show(...(outcome ? [outcome] : []), ...accounts(state ?? { error: "The extension did not answer." }));
}

// Only the user can turn it on, so all there is to do is to say so and go there.
send({ type: "setup" }).then((left) => (document.getElementById("setup").hidden = left?.incognito !== true));
document.getElementById("switch").addEventListener("click", showSwitch);

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
tabId = tab?.id ?? null;
refresh();
