// The extension's one privileged script. It talks to the agent-auth broker
// through Chrome native messaging, checks and opens what the phone approved,
// and puts it into the page.
//
// Rules it keeps, in the order they matter:
//
//   1. Which site? Chrome's own record of the tab (tab.url), read here. No
//      web page is ever asked what site it is, and no page can send this
//      script a message: there is no content script and nothing is
//      externally connectable.
//   2. Whose answer? Only one the paired phone MACed for the exact question
//      asked (lib.js, openAnswer). The broker, the native host and anything
//      else on this computer carry sealed boxes they cannot open or forge.
//   3. Where does it go? Into frames of that tab whose origin equals the
//      approved one, checked in the frame again at the moment of filling.
//      If the tab has moved to another site meanwhile, nothing is filled.
//   4. How long is it kept? Not at all once filled. If part of an approved
//      login had no field on the page yet (the password on a username-first
//      sign-in, or the authenticator code), that part alone waits in this
//      script's memory for at most HOLD_MS, tied to the tab and origin, and
//      is dropped on use, on timeout, or when the tab leaves the site.
//      Nothing secret is written to storage or logged.
//   5. Who asked? Usually you, by clicking. The agent may ask too (the last
//      section of this file), and then the rules tighten: it names a site and
//      nothing else, only a tab Chrome says is on that site is filled (in
//      front or not), the phone is told the agent asked, the form is
//      submitted at once, and nothing is held afterwards.

import { ensureKeys } from "./keys.js";
import { AnswerError, b64uEncode, cookieToSet, newAsk, openAnswer, openSession, totpCode } from "./lib.js";
import { fillFrame, frameOrigin, hookPasskey, pressPasskeyButton, probeFrame, settlePasskey, takePasskeyAsk } from "./page.js";

const HOST = "com.agentauth.fill";
const HOLD_MS = 60_000;
const SELF = new URL(chrome.runtime.getURL("/")).origin;

/** The fill in flight or just finished: { tabId, origin, account, code, status, detail, at }. One at a time. */
let job = null;
/** Approved values that had no field yet: { tabId, origin, password?, codes?, otp?, until }. */
let held = null;

// -- the broker, by way of the native host ---------------------------------------

function callHost(message) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = chrome.runtime.connectNative(HOST);
    } catch (e) {
      return reject(new Error(String(e?.message ?? e)));
    }
    let settled = false;
    port.onMessage.addListener((answer) => {
      settled = true;
      port.disconnect();
      resolve(answer);
    });
    port.onDisconnect.addListener(() => {
      if (settled) return;
      const why = chrome.runtime.lastError?.message ?? "";
      reject(
        new Error(
          /not found|forbidden/i.test(why)
            ? "agent-auth is not set up for this browser yet. In a terminal, run: agent-auth chrome install"
            : `The agent-auth broker did not answer. ${why}`.trim(),
        ),
      );
    });
    port.postMessage({ id: 1, ...message });
  });
}

// -- the tab ---------------------------------------------------------------------------

/** The tab's origin from Chrome itself, or null where nothing is ever filled. */
async function originOf(tabId) {
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return null;
  }
  let url;
  try {
    url = new URL(tab.url ?? "");
  } catch {
    return null; // no access to this tab, or no page in it
  }
  const local = url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname);
  return url.protocol === "https:" || local ? { origin: url.origin, url: url.origin + "/" } : null;
}

/** The documents in this tab that are the approved origin's own. Throws if the tab itself has left it. */
async function framesOf(tabId, origin) {
  const now = await originOf(tabId);
  if (now?.origin !== origin) throw new Error("The tab moved to another site while you were approving. Nothing was filled.");
  // Ask every reachable frame which origin it is, and send values only to
  // the documents that match. A frame from anywhere else never receives them,
  // not even into this extension's isolated script there.
  const frames = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: frameOrigin });
  return frames.filter((f) => f.result === origin && f.documentId).map((f) => f.documentId);
}

async function fillTab(tabId, origin, what) {
  const documentIds = await framesOf(tabId, origin);
  if (documentIds.length === 0) return [];
  const results = await chrome.scripting.executeScript({ target: { tabId, documentIds }, func: fillFrame, args: [origin, what] });
  return [...new Set(results.flatMap((r) => r.result?.filled ?? []))];
}

// -- holding what had no field yet ------------------------------------------------------

function dropHeld() {
  held = null;
}

function hold(tabId, origin, rest, until) {
  held = { tabId, origin, ...rest, until };
  setTimeout(() => {
    if (held && Date.now() >= held.until) dropHeld();
  }, Math.max(0, until - Date.now()) + 50);
}

async function heldFor(tabId) {
  if (!held) return null;
  if (Date.now() >= held.until || held.tabId !== tabId || (await originOf(tabId))?.origin !== held.origin) {
    if (Date.now() >= held.until || held.tabId === tabId) dropHeld();
    return null;
  }
  return held;
}

chrome.tabs.onRemoved.addListener((tabId) => {
  if (held?.tabId === tabId) dropHeld();
});

// What is held belongs to one visit to one site. When the tab starts loading
// something, look where it is now; anywhere else (or somewhere this extension
// can no longer see) ends it, even if the tab later comes back.
chrome.tabs.onUpdated.addListener(async (tabId, change) => {
  if (held?.tabId !== tabId || !(change.url || change.status === "loading")) return;
  const now = await originOf(tabId);
  if (held?.tabId === tabId && now?.origin !== held.origin) dropHeld();
});

/** The code to type now, from the ones computed at approval time. */
const codeNow = (h) => h.otp ?? h.codes?.find((c) => Date.now() < c.until)?.code;

/** Fill what can be filled, keep what cannot (for a short while), and say what happened. */
async function deliver(tabId, origin, values, until = Date.now() + HOLD_MS) {
  const what = {};
  if (values.username) what.username = values.username;
  if (values.password !== undefined) what.password = values.password;
  const code = codeNow(values);
  if (code !== undefined) what.code = code;
  const filled = await fillTab(tabId, origin, what);
  const rest = {};
  if (values.password !== undefined && !filled.includes("password")) rest.password = values.password;
  if (code !== undefined && !filled.includes("code")) {
    if (values.codes) rest.codes = values.codes;
    if (values.otp) rest.otp = values.otp;
  }
  // A second try keeps the first deadline: asking again never extends it.
  if (Object.keys(rest).length > 0) hold(tabId, origin, rest, until);
  else dropHeld();
  return { filled, waiting: Object.keys(rest).map((k) => (k === "password" ? "password" : "code")) };
}

function describe({ filled, waiting }) {
  const names = { username: "username", password: "password", code: "code" };
  const did = filled.length ? `Filled the ${filled.map((f) => names[f]).join(" and ")}.` : "Found no field to fill on this page.";
  const next = waiting.length
    ? ` The ${[...new Set(waiting)].join(" and ")} stays ready for up to a minute: open this menu again on the page that asks for it.`
    : "";
  return did + next;
}

// -- one fill, start to finish -------------------------------------------------------------

async function runFill(tabId, site, account, methods, ask, keys) {
  const answer = await callHost({
    type: "fill",
    url: site.url,
    account,
    methods,
    browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
  });
  if (answer.status !== "approved") {
    throw new Error(
      {
        denied: /ask again/.test(answer.detail ?? "")
          ? "You denied this account a moment ago, so your phone was not asked again. Try again in a minute."
          : "Denied on your phone.",
        off: answer.detail,
        refused: answer.detail,
        unavailable: answer.detail,
        rejected: "The answer from your phone did not check out, so nothing was filled.",
      }[answer.status] ?? answer.detail ?? "The broker refused.",
    );
  }
  let opened;
  try {
    opened = await openAnswer(
      answer,
      { origin: site.origin, account, methods, nonce: ask.nonce, code: ask.code },
      keys,
      Math.floor(Date.now() / 1000),
    );
  } catch (e) {
    throw new Error(
      e instanceof AnswerError
        ? `Nothing was filled: ${e.message}. If this keeps happening, link your phone again from the options page.`
        : "Nothing was filled: the answer could not be read.",
    );
  }
  const values = {};
  if (opened.login) {
    values.username = opened.login.username;
    values.password = opened.login.password;
  }
  if (opened.totp) {
    // The seed is used here and dropped. What may wait is two short-lived
    // codes: the current one and the next, in case the page takes a moment.
    const { period } = opened.totp;
    const nowS = Math.floor(Date.now() / 1000);
    const start = nowS - (nowS % period);
    values.codes = [
      { until: (start + period) * 1000, code: await totpCode(opened.totp, nowS) },
      { until: (start + 2 * period) * 1000, code: await totpCode(opened.totp, start + period) },
    ];
  }
  if (opened.otp) values.otp = opened.otp;
  return deliver(tabId, site.origin, values);
}

// -- messages from this extension's own pages ------------------------------------------------

/** What is in flight for this tab. Cheap: asks nothing of the broker, so the popup can poll it. */
async function progress(tabId) {
  const site = await originOf(tabId);
  const out = { site: site?.origin ?? null, job: job && job.tabId === tabId ? { ...job } : null, held: null };
  const h = await heldFor(tabId);
  if (h) {
    const what = [h.password !== undefined ? "password" : null, codeNow(h) !== undefined ? "code" : null].filter(Boolean);
    if (what.length > 0) out.held = { what, ms: h.until - Date.now() };
  }
  return { out, site };
}

async function state(tabId) {
  const { out, site } = await progress(tabId);
  if (!site) return out;
  try {
    const listed = await callHost({ type: "accounts", url: site.url });
    if (listed.status !== "ok") return { ...out, error: listed.detail ?? "The broker refused." };
    return { ...out, enabled: listed.enabled, detail: listed.detail, accounts: listed.accounts };
  } catch (e) {
    return { ...out, error: e.message };
  }
}

async function startFill(tabId, account, methods) {
  if (job?.status === "waiting") return { error: "Another fill is waiting for your phone." };
  const site = await originOf(tabId);
  if (!site) return { error: "Nothing is filled on this kind of page." };
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account, code: ask.code, status: "waiting", detail: "", at: Date.now() };
  job = mine;
  // Not awaited: the popup may close, and the fill must still finish. The
  // open native-messaging port keeps this worker alive meanwhile.
  runFill(tabId, site, account, methods, ask, keys).then(
    (result) => Object.assign(mine, { status: "done", detail: describe(result) }),
    (e) => Object.assign(mine, { status: "failed", detail: e.message }),
  );
  return { code: ask.code };
}

async function fillHeld(tabId) {
  const h = await heldFor(tabId);
  if (!h) return { error: "That approval has run out. Ask again." };
  try {
    return { detail: describe(await deliver(tabId, h.origin, h, h.until)) };
  } catch (e) {
    return { error: e.message };
  }
}

/** The popup has shown a finished job's outcome; it need not be shown again. */
function forget() {
  if (job?.status !== "waiting") job = null;
  return {};
}

// -- the agent asking ----------------------------------------------------------------------
//
// The agent, through the broker, may leave a request: "fill <account> on
// <site>". This script collects it over a native-messaging port it keeps
// open, and carries it out under rules stricter than a click's, because
// nobody at this browser chose the moment:
//
//   * Only where you allowed it: Chrome lets an extension touch a page nobody
//     clicked on only with site access, which you grant on the options page.
//     No grant, no listening.
//   * Only a tab whose page Chrome says is on the site named: the one in front
//     if it is, otherwise the one used last; it need not be in front. The
//     request cannot name a tab, a frame or a URL to open, and the tab is
//     looked at again after the phone answers.
//   * The phone is asked first and told the agent asked; the four digits are
//     on this extension's toolbar badge meanwhile.
//   * The form is submitted in the same step and nothing is kept afterwards,
//     so each page that needs something is its own approval.
//
// The agent learns how it ended, in words, and never a value. It does drive
// this browser, though, and can read a page it is on: see the docs.

const PATTERNS = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];

/**
 * The tab to act on for the agent: one whose page Chrome says is on that site,
 * whether or not it is in front. The tab in front if it qualifies, otherwise
 * the one used most recently. Null if no tab is open on the site.
 */
async function tabFor(origin) {
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({});
  } catch {
    return null;
  }
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  const on = [];
  for (const tab of tabs) {
    if (tab.id === undefined) continue;
    const site = await originOf(tab.id);
    if (site?.origin === origin) on.push({ tab, site });
  }
  on.sort((a, b) => (b.tab.id === front?.id) - (a.tab.id === front?.id) || (b.tab.lastAccessed ?? 0) - (a.tab.lastAccessed ?? 0));
  return on[0] ?? null;
}

/** Whether the tab is still on that site: looked at again just before anything is put into it. */
async function stillOn(tabId, origin) {
  return (await originOf(tabId))?.origin === origin;
}
const RETRY_MS = 5_000;
let agentPort = null;

const mayTouch = (origin) => {
  const u = new URL(origin);
  return chrome.permissions.contains({ origins: [`${u.protocol}//${u.hostname}/*`] });
};

async function anyGrant() {
  const granted = (await chrome.permissions.getAll()).origins ?? [];
  return granted.length > 0;
}

function badge(tabId, text) {
  // Best effort: the tab may be gone by the time the badge is cleared.
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#b3261e" }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action
    .setTitle({ tabId, title: text ? `The agent asked to sign in here. Your phone should show ${text}.` : "agent-auth" })
    .catch(() => {});
}

function validWish(wish) {
  return (
    wish &&
    typeof wish.id === "string" &&
    typeof wish.origin === "string" &&
    typeof wish.account === "string" &&
    Array.isArray(wish.methods) &&
    wish.methods.length > 0 &&
    wish.methods.every((m) => ["password", "totp", "otp", "passkey"].includes(m)) &&
    (wish.kind === undefined || wish.kind === "session" || wish.kind === "passkey")
  );
}

async function agentFill(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another fill is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) {
    return done("not_allowed", "This Chrome has not been told to let the agent ask on that site. The user allows it on the agent-auth extension's options page.");
  }
  const found = await tabFor(wish.origin);
  if (!found) {
    return done("wrong_tab", "No tab in Chrome is open on that site, so the phone was not asked. Open the site in a tab first.");
  }
  const { tab, site } = found;
  const tabId = tab.id;
  const wantsPassword = wish.methods.includes("password");
  let seen;
  try {
    const documentIds = await framesOf(tabId, site.origin);
    const probes = documentIds.length
      ? await chrome.scripting.executeScript({ target: { tabId, documentIds }, func: probeFrame, args: [site.origin] })
      : [];
    seen = probes.map((p) => p.result).filter(Boolean);
  } catch (e) {
    return done("failed", e.message);
  }
  if (seen.every((p) => p.inputs === 0)) return done("nothing_filled", "There is no field to fill on that page. The phone was not asked.");
  if (wantsPassword && seen.some((p) => p.password && !p.passwordInForm) && !seen.some((p) => p.passwordInForm)) {
    return done("failed", "The password field on that page is not inside a form, so it could not be submitted at once. The user can fill it from the extension's menu. The phone was not asked.");
  }

  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true };
  job = mine;
  badge(tabId, ask.code);
  try {
    const answer = await callHost({
      type: "fill",
      url: site.url,
      account: wish.account,
      methods: wish.methods,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    if (answer.status !== "approved") {
      // The broker has already told the agent; this is for the menu. Unless
      // the broker never heard the question (the native host could not reach
      // it): then nobody has, and the agent would wait out its whole timeout.
      if (answer.status === "error") await done("failed", `agent-auth could not be asked: ${answer.detail ?? "the daemon did not answer"}. The phone was not asked.`);
      Object.assign(mine, { status: "failed", detail: answer.status === "denied" ? "The agent asked to fill this page. Denied on your phone." : (answer.detail ?? "The agent's request was refused.") });
      return;
    }
    const opened = await openAnswer(
      answer,
      { origin: site.origin, account: wish.account, methods: wish.methods, nonce: ask.nonce, code: ask.code },
      keys,
      Math.floor(Date.now() / 1000),
    );
    const what = {};
    if (opened.login) {
      what.username = opened.login.username;
      what.password = opened.login.password;
    }
    if (opened.totp) what.code = await totpCode(opened.totp, Math.floor(Date.now() / 1000));
    if (opened.otp) what.code = opened.otp;
    // The tab may have moved on while the phone was asked: fill it only if it is still on the approved site.
    if (!(await stillOn(tabId, site.origin))) throw new Error("the tab left the site meanwhile, so nothing was filled");
    const documentIds = await framesOf(tabId, site.origin);
    const results = documentIds.length
      ? await chrome.scripting.executeScript({ target: { tabId, documentIds }, func: fillFrame, args: [site.origin, what, { submit: true }] })
      : [];
    const filled = [...new Set(results.flatMap((r) => r.result?.filled ?? []))];
    const submitted = results.some((r) => r.result?.submitted);
    const noForm = results.some((r) => r.result?.refused === "no_form");
    let said;
    if (filled.length === 0) {
      said = noForm
        ? "Nothing was filled: the password field is not inside a form."
        : "Approved, but there was no field for it on the page any more. Nothing was filled.";
    } else {
      said = `Filled the ${filled.join(" and ")}` + (submitted ? " and submitted the form." : ". There was no form to submit.");
      if (wantsPassword && !filled.includes("password")) {
        said += " The page had no password field yet: once it shows one, ask again (the user approves again).";
      }
    }
    Object.assign(mine, { status: "done", detail: `The agent asked. ${said}` });
    await done(filled.length ? "filled" : "nothing_filled", said);
  } catch (e) {
    const why = e instanceof AnswerError ? `the answer did not check out (${e.message})` : String(e?.message ?? e);
    Object.assign(mine, { status: "failed", detail: `The agent asked to fill this page. Nothing was filled: ${why}.` });
    await done("failed", `Nothing was filled: ${why}.`);
  } finally {
    badge(tabId, "");
  }
}

// -- the agent asking for this browser to be signed in, without a password coming here ----
//
// The better way, tried first: the broker signs in inside its own browser
// after the phone approves, and what arrives is that site's session cookies,
// sealed to this extension. They are set through chrome.cookies and the tab
// moves on, signed in. The agent that drives this browser never has a page
// with the password in it. The same rules as a fill decide whether to act at
// all: a tab on the site named, where you allowed it.

const LOAD_MS = 20_000;

/** Wait for the tab to finish loading whatever it is loading. True if it did in time. */
async function settled(tabId) {
  const until = Date.now() + LOAD_MS;
  await new Promise((r) => setTimeout(r, 300)); // let the navigation begin
  while (Date.now() < until) {
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      return false;
    }
    if (tab.status === "complete") return true;
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

async function agentSession(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  const u = new URL(wish.origin);
  const granted = await chrome.permissions.contains({ permissions: ["cookies"], origins: [`${u.protocol}//${u.hostname}/*`] });
  if (!granted) {
    return done("not_allowed", "This Chrome has not been told to let the agent ask on that site. The user allows it on the agent-auth extension's options page.");
  }
  const found = await tabFor(wish.origin);
  if (!found) {
    return done("wrong_tab", "No tab in Chrome is open on that site, so the phone was not asked. Open the site in a tab first.");
  }
  const { tab, site } = found;
  const tabId = tab.id;
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, session: true };
  job = mine;
  badge(tabId, ask.code);
  try {
    const answer = await callHost({
      type: "session",
      url: site.url,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    if (answer.status !== "approved") {
      // The broker has already told the agent; this is for the menu. Unless
      // the broker never heard the question (the native host could not reach
      // it): then nobody has, and the agent would wait out its whole timeout.
      if (answer.status === "error") await done("failed", `agent-auth could not be asked: ${answer.detail ?? "the daemon did not answer"}. The phone was not asked.`);
      Object.assign(mine, { status: "failed", detail: answer.status === "denied" ? "The agent asked to sign this browser in. Denied on your phone." : (answer.detail ?? "The agent's request was refused.") });
      return;
    }
    const opened = await openSession(answer, { origin: site.origin, nonce: ask.nonce, code: ask.code }, keys, Math.floor(Date.now() / 1000));
    if ((await originOf(tabId))?.origin !== site.origin) throw new Error("the tab moved to another site meanwhile");
    let set = 0;
    for (const cookie of opened.cookies) {
      const details = cookieToSet(cookie, site.origin);
      if (!details) continue;
      try {
        if (await chrome.cookies.set(details)) set += 1;
      } catch {
        // one cookie Chrome will not take (a public suffix, a prefix rule) does not stop the rest
      }
    }
    if (set === 0) throw new Error("Chrome accepted none of the session's cookies");
    // On to where the sign-in ended up, if that is on this site; otherwise look at the same page again.
    let landed = null;
    try {
      landed = new URL(opened.landed);
    } catch {
      landed = null;
    }
    if (landed && landed.origin === site.origin) await chrome.tabs.update(tabId, { url: landed.href });
    else await chrome.tabs.reload(tabId);
    if (!(await settled(tabId))) {
      // Not loaded in time: a login form may not have drawn yet, so no password box proves nothing.
      const said = "The session was set, but the page did not finish loading in time, so whether the site took it is not known. Look at the page before filling.";
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("failed", said);
      return;
    }
    // Did the site take it? A page that still shows a password box did not.
    let stillAsking = false;
    try {
      const documentIds = await framesOf(tabId, site.origin);
      const probes = documentIds.length
        ? await chrome.scripting.executeScript({ target: { tabId, documentIds }, func: probeFrame, args: [site.origin] })
        : [];
      stillAsking = probes.some((p) => p.result?.password);
    } catch {
      stillAsking = true; // the tab is somewhere this extension cannot see: not signed in here
    }
    if (stillAsking) {
      const said = "The site did not accept the handed-over session: the page still asks for a password. Some sites tie a session to the browser that made it. Use fill_in_my_browser instead.";
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("not_accepted", said);
    } else {
      Object.assign(mine, { status: "done", detail: "The agent asked, you approved, and this browser was signed in. No password was put into the page." });
      await done("signed_in", "Chrome is signed in on that site, and the tab has moved on. No password was put into the page.");
    }
  } catch (e) {
    const why = e instanceof AnswerError ? `the answer did not check out (${e.message})` : String(e?.message ?? e);
    Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. Nothing was changed: ${why}.` });
    await done("failed", `Nothing was changed: ${why}.`);
  } finally {
    badge(tabId, "");
  }
}

// -- the agent asking for its passkey to be used on the page in front -----------------
//
// The page asks navigator.credentials.get(); a hook put into the page for this
// one request catches the question; the broker asks the phone (an ordinary
// sign-in request: site, account, passkey) and signs; the page gets the
// assertion. No key or secret enters this browser. The origin the signature
// names is the one Chrome reports for the tab, sent by this script, not the
// page's say-so, and the broker builds the signed data from it.

const ASK_WAIT_MS = 20_000;

async function agentPasskey(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) {
    return done("not_allowed", "This Chrome has not been told to let the agent ask on that site. The user allows it on the agent-auth extension's options page.");
  }
  const found = await tabFor(wish.origin);
  if (!found) {
    return done("wrong_tab", "No tab in Chrome is open on that site, so the phone was not asked. Open the site in a tab first.");
  }
  const { tab, site } = found;
  const tabId = tab.id;
  let documentIds = [];
  // Answer the page's waiting request. True only if a document that asked took the answer.
  const settle = async (answer) => {
    if (!documentIds.length) return false;
    try {
      const results = await chrome.scripting.executeScript({ target: { tabId, documentIds }, world: "MAIN", func: settlePasskey, args: [answer] });
      return results.some((r) => r.result === true);
    } catch {
      return false; // the document that asked is gone
    }
  };
  const mine = { tabId, origin: site.origin, account: wish.account, code: "", status: "waiting", detail: "", at: Date.now(), agent: true };
  job = mine;
  try {
    documentIds = await framesOf(tabId, site.origin);
    if (documentIds.length === 0) throw new Error("the page has nothing of that site's to work with");
    await chrome.scripting.executeScript({ target: { tabId, documentIds }, world: "MAIN", func: hookPasskey, args: [site.origin] });
    // A page that asks on load (passkey autofill) already has; otherwise press its passkey button.
    const pending = async () => {
      const found = await chrome.scripting.executeScript({ target: { tabId, documentIds }, world: "MAIN", func: takePasskeyAsk });
      return found.map((f) => f.result).find(Boolean) ?? null;
    };
    await new Promise((r) => setTimeout(r, 300));
    let ask = await pending();
    if (!ask) {
      const recipe = typeof wish.button === "string" ? wish.button.slice(0, 80) : "";
      const pressed = await chrome.scripting.executeScript({ target: { tabId, documentIds }, func: pressPasskeyButton, args: [site.origin, recipe] });
      if (!pressed.some((p) => p.result)) throw new Error("found no “sign in with a passkey” button on the page, and the page did not ask for a passkey by itself");
      const until = Date.now() + ASK_WAIT_MS;
      while (!ask && Date.now() < until) {
        await new Promise((r) => setTimeout(r, 250));
        ask = await pending();
      }
    }
    if (!ask) throw new Error("the page did not ask for a passkey (some pages want the account name typed first)");
    badge(tabId, "key");
    const answer = await callHost({
      type: "passkey",
      url: site.url,
      agent_request: wish.id,
      challenge: ask.challenge,
      rp_id: ask.rpId,
      allow: ask.allow,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    if (answer.status !== "approved") {
      await settle(null);
      Object.assign(mine, { status: "failed", detail: answer.status === "denied" ? "The agent asked to use its passkey here. Denied on your phone." : (answer.detail ?? "The agent's request was refused.") });
      return; // the broker has told the agent
    }
    // The tab may have moved on while the phone was asked: answer only the page that asked, still on the site.
    if (!(await stillOn(tabId, site.origin))) {
      await settle(null);
      throw new Error("the tab left the site meanwhile");
    }
    if (!(await settle(answer.credential))) {
      throw new Error("the page that asked had reloaded or moved on, so its passkey request was not answered");
    }
    Object.assign(mine, { status: "done", detail: "The agent asked, you approved, and its passkey answered the page." });
    await done("filled", "The page's passkey request was answered with the agent's passkey. The page now checks it.");
  } catch (e) {
    await settle(null);
    Object.assign(mine, { status: "failed", detail: `The agent asked to use its passkey here. ${String(e?.message ?? e)}.` });
    await done("failed", `Nothing was signed: ${String(e?.message ?? e)}.`);
  } finally {
    badge(tabId, "");
  }
}

function hangUp() {
  const port = agentPort;
  agentPort = null;
  try {
    port?.disconnect();
  } catch {
    // already gone
  }
}

/** Keep one port open and ask it, over and over, whether the agent wants anything. */
async function listen() {
  if (!(await anyGrant())) return hangUp();
  if (agentPort) return;
  let port;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch {
    return; // not installed yet; the alarm tries again
  }
  agentPort = port;
  const askNext = () => {
    if (agentPort !== port) return;
    try {
      port.postMessage({ type: "agent_next" });
    } catch {
      if (agentPort === port) agentPort = null;
    }
  };
  port.onMessage.addListener(async (answer) => {
    if (agentPort !== port) return;
    if (answer?.status !== "ok") return void setTimeout(askNext, RETRY_MS); // broker not running; do not spin
    if (answer.wish) {
      try {
        const wish = answer.wish;
        if (validWish(wish)) await ({ session: agentSession, passkey: agentPasskey }[wish.kind] ?? agentFill)(wish);
      } catch {
        // one bad request must not end the listening
      }
    }
    askNext();
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    if (agentPort === port) agentPort = null;
  });
  askNext();
}

// The open port keeps this worker running. Should Chrome stop it anyway, or
// the broker restart, the alarm starts the listening again within a minute.
chrome.alarms.create("agent-listen", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "agent-listen") listen();
});
chrome.runtime.onStartup.addListener(listen);
chrome.runtime.onInstalled.addListener(listen);
chrome.permissions.onAdded.addListener(listen);
chrome.permissions.onRemoved.addListener(listen);
listen();

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  // Only this extension's own pages. With no content scripts there is no
  // other sender today; this keeps it that way if one is ever added.
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(SELF + "/")) return false;
  const tabId = Number(message?.tabId);
  const work =
    message?.type === "state"
      ? state(tabId)
      : message?.type === "fill"
        ? startFill(tabId, String(message.account), [...message.methods].map(String))
        : message?.type === "fillHeld"
          ? fillHeld(tabId)
          : message?.type === "progress"
            ? progress(tabId).then((p) => p.out)
            : message?.type === "seen"
              ? Promise.resolve(forget())
              : Promise.resolve({ error: "unknown message" });
  work.then(respond, (e) => respond({ error: String(e?.message ?? e) }));
  return true; // the answer comes later
});
