// The extension's one privileged script. It talks to the agent-auth broker
// through Chrome native messaging, checks and opens what the phone approved,
// and puts it into the page.
//
// Rules it keeps, in the order they matter:
//
//   1. Which site? Chrome's own record of the tab (tab.url), read here. No
//      web page is ever asked what site it is, and no page can send this
//      script a message: nothing is externally connectable, and the one
//      standing content script (ask.js) runs on agent-auth's own page only.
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
//      front or not), the phone is told the agent asked, each form is
//      submitted at once, and what a later step of the same sign-in still
//      needs waits at most STEP_MS for it.

import { ensureKeys, reloadedFor, setReloadedFor } from "./keys.js";
import { AnswerError, INCOGNITO_OFF, b64uEncode, carries, cookieToCopy, cookieToSet, needsReload, newAsk, openAnswer, openSession, totpCode, waitForNextCode } from "./lib.js";
import { armPasskey, disarmPasskey, frameOrigin, onPage, pressMarked, pressPasskeyButton, putStorage, readStorage, settlePasskey, takePasskeyAsk } from "./page.js";
import { PrivateWindow, WINDOW_CLOSED, closeLeftOver, isAllowed, setUpSwitch } from "./private_window.js";
import { standing } from "./standing.js";

const HOST = "com.agentauth.fill";
const HOLD_MS = 60_000;
const SELF = new URL(chrome.runtime.getURL("/")).origin;

/** A sign-in in the private window that is under way: { tabId: the ordinary tab it is for, stop(why) }. */
let inPrivate = null;
/** Requests from agent-auth's own page under way. */
let pageAsks = 0;
/** Which files this is running, as the updater wrote it into the manifest; "" for a copy nobody updates. */
const VERSION = chrome.runtime.getManifest().version_name ?? "";
/** The fill in flight or just finished: { tabId, origin, account, code, status, detail, at }. One at a time. */
let job = null;
/** Approved values that had no field yet: { tabId, origin, password?, codes?, otp?, until }. */
let held = null;
/** Something of a sign-in is under way or kept for its next page: not the moment to start afresh. */
const busy = () => job?.status === "waiting" || inPrivate !== null || pageAsks > 0 || (held !== null && held.until > Date.now());

// -- the broker, by way of the native host ---------------------------------------

/** `took` is given a way to end the call early: the native host then takes the request back. */
function callHost(message, took) {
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
    took?.(() => {
      if (settled) return;
      settled = true;
      port.disconnect();
      resolve({ status: "withdrawn", detail: "The request was taken back." });
    });
    port.postMessage({ id: 1, ...message });
  });
}

/** The port that brought the agent's request, while that is being worked on: its host then has nothing else to do. */
let idlePort = null;
/** What was asked over it and not answered yet, by number. */
const asked = new Map();
let lastAsked = 0;

/** For calls the broker answers at once. Over the open port where there is one, which saves starting a program for each. */
function tellHost(message) {
  const port = idlePort;
  if (!port) return callHost(message);
  return new Promise((resolve, reject) => {
    const id = `t${(lastAsked += 1)}`;
    asked.set(id, { resolve, reject });
    try {
      port.postMessage({ ...message, id });
    } catch {
      asked.delete(id); // closed a moment ago, and nothing was sent
      callHost(message).then(resolve, reject);
    }
  });
}

/**
 * The tab or window of a request has closed. Never over the open port: when all of Chrome is closing, that would still get
 * through and tell the agent that a tab was closed. A new program is not started then, and the broker says it was Chrome.
 */
function takenBack(wish, detail) {
  return callHost({ type: "agent_done", request: wish.id, status: "failed", detail }).catch(() => {});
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

const PAGE_MS = 5_000;

/**
 * chrome.scripting.executeScript, for pages that misbehave: it does not wait
 * for a document to finish loading (one embedded advertisement can keep a
 * page "loading" for ever), and it gives up on a page that does not answer
 * (one showing an alert box answers nothing until someone closes it).
 */
// page.js, click(): from our own injected function only; a page cannot send this.
chrome.runtime.onMessage.addListener((message, sender) => {
  if (message?.type !== "press" || sender.id !== chrome.runtime.id || !sender.tab || !sender.documentId) return;
  chrome.scripting
    .executeScript({ target: { tabId: sender.tab.id, documentIds: [sender.documentId] }, world: "MAIN", injectImmediately: true, func: pressMarked, args: [String(message.mark)] })
    .catch(() => {}); // the page has gone on
});

/** What the agent pointed out in a tab, while its request lasts: goes along with every look at that page. */
const pointedOut = new Map();

async function inPage(injection) {
  const fields = injection.func === onPage && pointedOut.get(injection.target.tabId);
  if (fields) {
    const [origin, step, what, how] = injection.args;
    injection = { ...injection, args: [origin, step, what ?? {}, { ...how, fields }] };
  }
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("the page is not answering; it may be showing a message box")), PAGE_MS);
  });
  try {
    return await Promise.race([chrome.scripting.executeScript({ injectImmediately: true, ...injection }), late]);
  } finally {
    clearTimeout(timer);
  }
}

/** The documents in this tab that are the approved origin's own. Throws if the tab itself has left it. */
async function framesOf(tabId, origin) {
  const now = await originOf(tabId);
  if (now?.origin !== origin) throw new Error("The tab moved to another site while you were approving. Nothing was filled.");
  // Ask every reachable frame which origin it is, and send values only to
  // the documents that match. A frame from anywhere else never receives them,
  // not even into this extension's isolated script there.
  const frames = await inPage({ target: { tabId, allFrames: true }, func: frameOrigin });
  return frames.filter((f) => f.result === origin && f.documentId).map((f) => f.documentId);
}

async function fillTab(tabId, origin, what) {
  const documentIds = await framesOf(tabId, origin);
  if (documentIds.length === 0) return [];
  const results = await inPage({ target: { tabId, documentIds }, func: onPage, args: [origin, "fill", what] });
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
  if (inPrivate?.tabId === tabId) inPrivate.stop("The tab was closed before the sign-in was finished");
  // Nobody should go on answering for a page that is gone.
  if (job?.tabId === tabId && job.status === "waiting") job.closed?.();
});

const CLOSED = "The tab was closed before the sign-in was finished, so the request was taken back. It is not signed in. Open the site again, then ask again.";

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

/** What an opened answer puts into fields: a name and password, and codes good for about a minute. */
async function toFill(opened) {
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
  return values;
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
  return deliver(tabId, site.origin, await toFill(opened));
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
//     No grant, and the agent is told so; no page is looked at.
//   * Only a tab whose page Chrome says is on the site named: the one in front
//     if it is, otherwise the one used last; it need not be in front. The
//     request cannot name a tab, a frame or a URL to open, and the tab is
//     looked at again after the phone answers.
//   * The phone is asked first and told the agent asked; the four digits are
//     on this extension's toolbar badge meanwhile.
//   * Each form is submitted in the same step as it is filled. A sign-in that
//     asks for the name first gets the password when its next step shows, from
//     the same approval, if that comes within STEP_MS and on the same site.
//     Then everything is dropped.
//
// The agent learns how it ended, in words, and never a value. It does drive
// this browser, though, and can read a page it is on: see the docs.

const PATTERNS = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];

/** The page a tab is on, as it is named to a person: the path, without what follows "?", which may be private. */
const pathOf = (url) => {
  try {
    return new URL(url).pathname;
  } catch {
    return "/";
  }
};

/**
 * The tab to act on for the agent: one whose page Chrome says is on that site,
 * whether or not it is in front. `{ tab, site }`, or null if no tab is open on
 * the site, or `{ pages }` when it has sign-in forms on several pages.
 *
 * Any website can open a page of the site in a new tab, and on some sites that
 * can be a page somebody else wrote, with a form of its own. So "the tab used
 * last" is not a choice between two forms: the agent has to say which page it
 * means, and the phone shows it. A tab on the very page the agent named goes
 * first; among tabs on one page, the one in front, then the one used last.
 */
async function tabFor(origin, url = "") {
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({});
  } catch {
    return null;
  }
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  const on = [];
  for (const tab of tabs) {
    if (tab.id === undefined || tab.incognito) continue; // seen only where the owner allowed that, for private_window.js
    const site = await originOf(tab.id);
    if (site?.origin === origin) on.push({ tab, site, path: pathOf(tab.url) });
  }
  on.sort((a, b) => (b.tab.url === url) - (a.tab.url === url) || (b.tab.id === front?.id) - (a.tab.id === front?.id) || (b.tab.lastAccessed ?? 0) - (a.tab.lastAccessed ?? 0));
  if (new Set(on.map((t) => t.path)).size < 2) return on[0] ?? null;
  const named = url && on.find((t) => t.path === pathOf(url));
  if (named) return named;
  const forms = [];
  for (const t of on) {
    if (!t.tab.discarded && (await look(t.tab.id, origin)).some((d) => d.signIn || d.code)) forms.push(t);
  }
  const pages = [...new Set(forms.map((t) => t.path))];
  return pages.length > 1 ? { pages } : (forms[0] ?? on[0]);
}

const severalPages = (pages) =>
  `Several pages of that site with a sign-in form are open: ${pages.slice(0, 5).map((p) => p.slice(0, 80)).join(" and ")}. Another website may have opened one of them. Give the full address of the one you opened yourself. The phone was not asked.`;

/** Chrome puts background tabs to sleep and drops their page; nothing can be read from one until it is loaded again. */
async function awake(tab) {
  if (!tab.discarded) return;
  await chrome.tabs.reload(tab.id);
  await settled(tab.id);
}

/** Whether the tab is still on that site: looked at again just before anything is put into it. */
async function stillOn(tabId, origin) {
  return (await originOf(tabId))?.origin === origin;
}

const NOT_ALLOWED = "This Chrome has not been told to let the agent ask on that site. The user allows it on the agent-auth extension's options page, under Let the agent ask. The phone was not asked. Do not retry; tell the user.";
const NO_FORM_EITHER = " The tab in Chrome shows no sign-in form either, so it could not go on from there. Open the site's own sign-in page in that tab and ask once more with that page's address. If the page wants terms accepted first, ask the user.";
const NO_TAB = "No tab in Chrome is open on that site, so the phone was not asked. Open the site in a tab first.";
const NO_TAB_HERE = `${NO_TAB} If it is open and the site moved it to another of its addresses, the user has to allow that address too, on the agent-auth extension's options page, under Let the agent ask.`;
const RETRY_MS = 5_000;
let agentPort = null;

const mayTouch = (origin) => {
  const u = new URL(origin);
  return chrome.permissions.contains({ origins: [`${u.protocol}//${u.hostname}/*`] });
};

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

const pause = (ms) => new Promise((r) => setTimeout(r, ms));

/** What went wrong, in words the agent may read. Chrome names the page in some errors, and that can be the private window's. */
const wentWrong = (e) => String(e?.message ?? e).replace(/[a-z][\w+.-]*:\/\/[^\s"']*/gi, "(an address)");

const DRAW_MS = 5_000; // how long a page gets to draw its sign-in form before "there is none" is believed
const STEP_MS = 20_000; // how long an approved value waits for the step of the sign-in that asks for it
const TEXT_MS = 30_000; // how long choosing "text me a code" on a page may take in all,
const TEXT_IDLE_MS = 8_000; // and since the last thing that could be pressed,
const TEXT_SENT_MS = 20_000; // or since the text was ordered: a slow site shows the box for the code only then
const PRESSED_MS = 1_000;
const HOLD_ASK_MS = 900_000; // the longest a question may wait on the phone
const RESULT_MS = 12_000; // how long a site gets to take a login before the agent is told it did not,
const CALM_MS = 600; // how long a page has to have stopped asking for what was sent before that is said
const CODE_CALM_MS = 300; // the same where it asks for a code instead, which no page does by accident
const ASKS_AGAIN_MS = 5_000; // how long a page that has loaded since may go on asking for it before that is its answer,
const SLOW_MS = 45_000; // and how long while its answer has not even begun to arrive

/**
 * What each of the tab's documents on this site shows (see "look" in page.js), the page itself before
 * the frames in it. Empty while the tab is between pages.
 */
async function look(tabId, origin) {
  try {
    const documentIds = await framesOf(tabId, origin);
    if (!documentIds.length) return [];
    const seen = await inPage({ target: { tabId, documentIds }, func: onPage, args: [origin, "look"] });
    return seen
      .filter((s) => s.result && s.documentId)
      .sort((a, b) => a.frameId - b.frameId)
      .map((s) => ({ ...s.result, documentId: s.documentId }));
  } catch {
    return [];
  }
}

/** Which page the tab itself is showing: a new one for each page that is loaded. */
async function topDocument(tabId) {
  const [top] = await inPage({ target: { tabId }, func: frameOrigin });
  return top?.documentId;
}

/** What those documents say of whoever is looking at them: signed in, or before a second step (standing.js). */
async function standingOf(tabId, documents) {
  if (!documents.length) return [];
  try {
    const seen = await inPage({ target: { tabId, documentIds: documents.map((d) => d.documentId) }, func: standing });
    return seen.map((s) => s.result).filter(Boolean);
  } catch {
    return [];
  }
}

/** Look until `enough(documents)` returns something, or time is up. */
async function watch(tabId, origin, ms, enough) {
  const until = Date.now() + ms;
  for (;;) {
    const found = await enough(await look(tabId, origin));
    if (found || Date.now() >= until) return found || null;
    await pause(250);
  }
}

/** A sign-in form this extension must not fill, but can point at: in a frame from another site. */
async function formElsewhere(tabId, origin) {
  try {
    const frames = await inPage({
      target: { tabId, allFrames: true },
      func: () => (document.querySelector("input[type=password]") ? location.origin : null),
    });
    return frames.map((f) => f.result).find((o) => o && o !== origin) ?? null;
  } catch {
    return null;
  }
}

/**
 * Where the approved values go next, if anywhere on what is showing: [document, the values for it].
 * `passwordSent`: this request already put the password in.
 */
function nextStep(documents, values, passwordSent) {
  if (values.password !== undefined) {
    const doc = documents.find((d) => d.password);
    if (doc) return [doc, { username: values.username, password: values.password }];
    if (values.username) {
      const first = documents.find((d) => d.name);
      if (first) return [first, { username: values.username }];
    }
  } else if (codeNow(values) !== undefined) {
    // After a password, only once its field is gone: the code belongs to the next step. A code asked for by itself goes in beside one.
    const doc = passwordSent && documents.some((d) => d.password) ? null : documents.find((d) => d.code);
    if (doc) return [doc, { code: codeNow(values) }];
  }
  return null;
}

/** The address the tab is on now, if it is asking for a code there (or, with `ways`, how to send one) and this extension may look; else null. */
async function asksForCodeAt(tabId, ways = false) {
  const now = await originOf(tabId);
  if (!now || !(await mayTouch(now.origin))) return null;
  const until = Date.now() + DRAW_MS;
  let seen = 0;
  while (Date.now() < until && (await stillOn(tabId, now.origin))) {
    const shows = await look(tabId, now.origin);
    seen = shows.some((d) => d.code || (ways && d.texts)) && !shows.some((d) => d.password) ? seen + 1 : 0;
    if (seen >= 2) return now.origin; // twice: not a page on its way out
    await pause(300);
  }
  return null;
}

/**
 * The owner wants a texted code: get there on the page, as a person would.
 * Returns { offer }, the site's own words, when the next press would have the
 * text sent and the owner has not seen them yet; { at }, the address that asks
 * for the texted code, once it was sent; or null where that could not be done.
 * `way` carries what was pressed from the one to the other, and what they agreed to. No secret is involved.
 */
async function haveItTexted(tabId, origin, way) {
  let calm = 0;
  let changed = Date.now();
  const until = changed + TEXT_MS;
  while (Date.now() < until && Date.now() - changed < (way.sent ? TEXT_SENT_MS : TEXT_IDLE_MS)) {
    if (!(await stillOn(tabId, origin))) {
      const at = way.sent ? await asksForCodeAt(tabId) : null;
      return at && { at };
    }
    const seen = [];
    try {
      // One document at a time, and one press before everything is looked at again.
      for (const id of await framesOf(tabId, origin)) {
        const [{ result }] = await inPage({ target: { tabId, documentIds: [id] }, func: onPage, args: [origin, "text", way] });
        if (result) seen.push(result);
        if (result?.did || result?.several || result?.offer) break;
      }
    } catch {
      // between two pages
    }
    const last = seen.at(-1);
    const stuck = seen.find((s) => s.stuck)?.stuck;
    if (seen.length) way.stuck = stuck === "wanting" ? stuck : way.sent ? "sent" : (stuck ?? "none");
    if (last?.several) return null;
    if (last?.offer) return { offer: last.offer };
    way.idle = last?.did ? 0 : (way.idle ?? 0) + 1;
    if (last?.did) {
      way.pressed.push(last.did);
      way.sent ||= Boolean(last.sends);
      changed = Date.now();
      calm = 0;
      await pause(PRESSED_MS);
      continue;
    }
    calm = way.sent && seen.some((s) => s.code) ? calm + 1 : 0;
    if (calm >= 3) return { at: origin };
    await pause(300);
  }
  return null;
}

/** Where haveItTexted got stuck, for the agent. Fixed words, never the page's. */
const STUCK_SAID = {
  none: "no such option was found on the page",
  several: "there is more than one phone number to choose from",
  unchosen: "the option was found but did not take the click",
  unsendable: "the option was chosen but no button to send it was found",
  wanting: "the page wants something else filled in first, such as part of the phone number",
  sent: "the button to send it was pressed, but no box for the code followed",
};
const howToGoOn = (stuck) =>
  stuck === "sent"
    ? "A text may be on its way: do not have another one sent unless the user says that nothing came. Look at the page, and once it has a box for the code ask with fill=phone_code. Do not send the login again."
    : "Choose it on the page yourself (if there are several phone numbers, ask the user which), then ask with fill=phone_code. Do not send the login again.";

const WAITS = "If it waits for the user to approve in an app or to open a link, tell them now, with any number it shows, and wait on that page. If it has a button that sends a code, ask them first, then ask with fill=phone_code. Do not send the login again.";

const WAYS_SAID = "The page now asks how to send the user a code. Ask the user which way they want, choose that on the page, then ask with fill=phone_code.";

/**
 * Whether the site took what was sent: what the page shows once it has settled.
 * [status, words for the agent, the address that now asks for a code if one does]. `from`: the document it was sent from.
 */
async function howItWent(tabId, origin, sentPassword, from, wish) {
  const most = Date.now() + SLOW_MS;
  let until = Date.now() + RESULT_MS;
  let calm = 0; // since when the page has not asked for it, and
  let still = 0; // since when a new page has
  let last = [];
  let waiting = false;
  while (Date.now() < until) {
    await pause(150);
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      return ["filled", "The tab was closed after that."];
    }
    if (!(await stillOn(tabId, origin))) {
      const asks = sentPassword ? await asksForCodeAt(tabId, true) : null;
      if (asks && !(await look(tabId, asks)).some((d) => d.code)) return ["filled", `${WAYS_SAID} It is on ${asks}.`, asks, true];
      if (asks) return ["filled", `The page now asks for a code, on ${asks}: for an authenticator code, ask again with that address and fill=code; for one sent to the user, fill=phone_code.`, asks];
      return ["filled", "The tab then moved on to another address, of the same site or of another one: look at the page there to see whether it is signed in. " + WAITS];
    }
    last = await look(tabId, origin);
    from ??= last[0]?.documentId;
    // Still that page, and loading: the site has not answered. What it shows says nothing about the login.
    waiting = tab.status !== "complete" && (!last.length || last[0].documentId === from);
    if (waiting) until = Math.min(most, Date.now() + RESULT_MS);
    if (tab.status !== "complete" || !last.length) {
      calm = still = 0;
      continue;
    }
    const blocked = last.find((d) => d.sent?.how === "blocked")?.sent;
    if (blocked) {
      return ["not_accepted", {
        incomplete: "But the page's own check stopped it: something else on the form is missing or wrong (a box to tick, a field to fill). Nothing was sent, and the password was taken out again. Look at the page, complete it, then ask again.",
        asleep: "But the page kept its sign-in button switched off, so nothing was sent, and the password was taken out again. It may want something first, such as a captcha. Look at the page and tell the user.",
        shown: "But the button that was pressed made the password readable instead of sending it, so it was taken out again at once. Name the button that signs in.",
        address: "But that form would have put the password into the page's address, so it was stopped and taken out again. Tell the user.",
      }[blocked.why]];
    }
    await noteSignedIn(wish, tabId, last, 0.6); // 150 ms apart, and judge's are 250
    const code = sentPassword && last.some((d) => d.code) && !last.some((d) => d.password);
    const asking = !code && (last.some((d) => d.signIn) || (!sentPassword && last.some((d) => d.code)));
    const now = Date.now();
    calm = asking ? 0 : calm || now;
    still = asking && last[0].documentId !== from ? still || now : 0;
    if (still && now - still >= ASKS_AGAIN_MS) break; // the site has answered, and wants it once more
    const calmFor = calm ? now - calm : -1;
    if (code && calmFor >= CODE_CALM_MS) {
      return ["filled", "The page now asks for a code: for an authenticator code, ask again with fill=code; for one sent to the user, fill=phone_code.", origin];
    }
    if (sentPassword && calmFor >= CALM_MS && last.some((d) => d.texts)) return ["filled", WAYS_SAID, origin, true];
    // Not the page's own words or title: a page that kept the password could pass it to the agent that way.
    if (calmFor >= CALM_MS && last.some((d) => d.broken)) {
      return ["not_accepted", "But the site then showed an error page, so it is most likely not signed in. The login itself may be right. Do not send it again by yourself: look at the page, tell the user, and ask whether to try once more."];
    }
    if (calmFor >= CALM_MS) return ["filled", "The page no longer asks for it. That alone does not show that it is signed in: look at the page. " + WAITS];
  }
  if (waiting) return ["filled", "The site has not answered yet, so whether it took it is not known. Do not send it again: look at the page in a while."];
  if (last.some((d) => d.signIn || (!sentPassword && d.code))) {
    if (!sentPassword) return ["not_accepted", "The page still asks for a code: this one was mistyped or too old, or the site wants a second one. If there was a password before it, that was accepted, so do not send the login again. Look at the page. If it wants a new code sent, tell the user; then ask again with fill=phone_code (or fill=code for an authenticator code), at most twice.", last.some((d) => d.code && d.sure) ? origin : null];
    return ["not_accepted", "The page still asks for it, so the site most likely turned it down, or wants something else first (a captcha, a box to tick). Do not send it again: repeated wrong logins lock accounts. Look at the page and tell the user."];
  }
  return ["filled", "The page had not finished loading when this was written: look at it."];
}

const AWAY_SAID = "Nothing was filled: that form sends what is typed to another address, which the user has not been shown. Look at the page, and if it is still the right one, ask again: the phone then names that address.";

/** What was wrong with the agent's names, for the agent. */
const WRONG = {
  none: "nothing that can be seen on the page goes by that",
  several: "more than one thing on the page goes by that; use a narrower selector",
  wrong_kind: "that is not a box for it",
  other_form: "that belongs to another form than the rest",
  plainer: "another form on the page says more plainly that it is the sign-in",
  sign_up: "that is for signing up or for a new password",
  not_that: "that button does something else than sending this on",
  elsewhere: "it would send what is filled in to another address",
};

async function agentFill(wish) {
  if (!wish.fields) return await agentFillHere(wish);
  try {
    return await agentFillHere(wish);
  } finally {
    pointedOut.clear();
  }
}

/** What is wrong with the names the agent gave for a login on this page, in words for it; "" if nothing is. Asks nobody. */
async function namesTrouble(tabId, origin, fields) {
  const good = (d) => (d.pointed?.any && !["password", "code", "username", "button"].some((k) => d.pointed.wrong[k] && d.pointed.wrong[k] !== "none") && !(d.pointed.wrong.button && fields.button) ? d : null);
  const docs = await watch(tabId, origin, DRAW_MS, (all) => (all.some(good) ? all : null));
  if (!docs) {
    const seen = (await look(tabId, origin)).map((d) => d.pointed?.wrong ?? {});
    const say = Object.keys(fields).map((k) => [k, seen.map((w) => w[k]).find((w) => w && w !== "none") ?? (seen.every((w) => w[k]) ? "none" : "")]).filter(([, w]) => w);
    return `The fields you named could not be used. ${say.map(([k, w]) => `${k}: ${WRONG[w]}`).join(". ")}. Look at the page and name them again, by selector or visible name, or leave \`fields\` out. The phone was not asked.`;
  }
  if (docs.filter(good).length > 1) return "The fields you named are in more than one part (frame) of the page. Use narrower selectors. The phone was not asked.";
  return "";
}

/** What the page calls the named fields: { parts, differs }, or null. */
const namedOn = async (tabId, origin) => (await look(tabId, origin)).map((d) => d.pointed).find((x) => x?.any && x.parts.length) ?? null;

async function agentFillHere(wish) {
  const done = (status, detail) => tellHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another fill is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) return done("not_allowed", NOT_ALLOWED);
  const found = await tabFor(wish.origin, wish.url);
  if (!found) return done("wrong_tab", NO_TAB);
  if (found.pages) return done("wrong_tab", severalPages(found.pages));
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  if (wish.fields) pointedOut.set(tabId, wish.fields);
  if (wish.fields && !wish.step) {
    // Named by the agent: that and nothing else, so what is wrong with it is said before the phone is asked.
    const trouble = await namesTrouble(tabId, site.origin, wish.fields);
    if (trouble) return done("nothing_filled", trouble);
  }
  if (wish.step && (wish.fields || !(await look(tabId, site.origin)).some((d) => d.code))) {
    // Whatever the page asks for now, because the agent says that it asks for something.
    const found = await watch(tabId, site.origin, DRAW_MS, () => true) && (await readAsk(tabId, site.origin));
    if (wish.fields && !found?.helped) {
      return done("nothing_filled", "What you named in `fields` could not be used: each entry of `boxes` and `choices` has to be exactly one thing that can be seen on the page, boxes have to be there to type or choose in, and buttons that pay, buy or delete are refused. Look at the page and name them again. The phone was not asked.");
    }
    if (found && (await askInItsWords({ ...wish, tabId }, found, site.origin, done, ""))) return;
    return done("nothing_filled", found
      ? "The phone could not be asked about that page."
      : "There is nothing on that page that can be put to the user: no box to fill in and no clear choice. If there is, name it in `fields` as `boxes` or `choices`. A sign-in form is asked for with fill=login. The phone was not asked.");
  }
  const wantsPassword = wish.methods.includes("password");
  // Look before ringing the phone. A page may still be drawing itself, so "nothing here" has to last.
  const usable = (documents) =>
    wantsPassword ? documents.some((d) => (d.password ? d.canSend : d.name)) : documents.some((d) => d.code || (sentOut && d.texts));
  const sentOut = wish.methods.length === 1 && wish.methods[0] === "otp";
  if (!(await watch(tabId, site.origin, DRAW_MS, usable))) {
    if (!(await stillOn(tabId, site.origin))) return done("wrong_tab", NO_TAB);
    const seen = await look(tabId, site.origin);
    if (wantsPassword && seen.some((d) => d.password)) {
      return done("failed", "The page has a password field but no form and no sign-in button, so the password could not be sent on at once. The user can fill it from the extension's menu. The phone was not asked.");
    }
    if (wantsPassword && seen.some((d) => d.signUp)) {
      return done("nothing_filled", "That page is for signing up or changing a password, not for signing in. Open the sign-in page. The phone was not asked.");
    }
    const elsewhere = await formElsewhere(tabId, site.origin);
    if (elsewhere) {
      return done("nothing_filled", `The sign-in form on that page is in a frame from ${elsewhere}. Open that address in a tab of its own and ask for it there. The phone was not asked.`);
    }
    return done("nothing_filled", wantsPassword ? "There is no sign-in field on that page. The phone was not asked." : "That page does not ask for a code. The phone was not asked.");
  }

  if (sentOut && !(await look(tabId, site.origin)).some((d) => d.code)) {
    // The page first asks how to send the code. The owner is shown what it says about a text before one is sent.
    const way = { pressed: [], sent: false, agreed: null };
    const offer = (await haveItTexted(tabId, site.origin, way))?.offer;
    const found = await readAsk(tabId, site.origin);
    if (found?.ask.choices.length && (await askInItsWords({ ...wish, tabId, way }, found, site.origin, done, "", offer ? { offer } : {}))) return;
    const step = offer && (await tellHost({ type: "agent_step", request: wish.id, url: `${site.origin}/`, offer }).catch(() => null));
    if (step?.status !== "ok") {
      return done("text_me", `The page asks how to send the code, and that could not be answered automatically${STUCK_SAID[way.stuck] && !offer ? ` (${STUCK_SAID[way.stuck]})` : ""}. The phone was not asked. Ask the user which way they want, choose that on the page, then ask again with fill=phone_code.`);
    }
    return askAndFill({ ...wish, methods: step.methods, way: { ...way, agreed: offer } }, tab, site, done);
  }
  await askAndFill(wish, tab, site, done);
}

const MOST_ANSWERS = 4; // in one sign-in, whatever the page calls each question
const MOVED_MS = 15_000; // how long a page gets to go on after a choice, an answer or an approval elsewhere

/** What else the page wants at this step, in its own words: { ask, sum, body, likely, documentId }, or null. Of several frames, one that is plainly about signing in. */
async function readAsk(tabId, origin) {
  let first = null;
  try {
    for (const documentId of await framesOf(tabId, origin)) {
      const [{ result }] = await inPage({ target: { tabId, documentIds: [documentId] }, func: onPage, args: [origin, "ask"] });
      if (result?.likely) return { ...result, documentId };
      if (result) first ??= { ...result, documentId };
    }
  } catch {
    // between two pages, or gone
  }
  return first;
}

/**
 * Is it the sign-in that asks this? The page function goes by the page alone,
 * and one can sign out of settings and mails too, so a way to sign out makes
 * it say no. Right after the password, though, a page that is little else than
 * a second step, or than a box to fill in under words that say it is not done
 * (or that this cannot read), is that step, "Log out" on it or not.
 * auth/page_step.py does the same.
 */
async function isStep(tabId, origin, found, entered) {
  if (!found || found.likely) return Boolean(found);
  return Boolean(entered) && (await standingOf(tabId, await look(tabId, origin))).some((s) => s.second || (s.shut && !s.barred && (!s.full || s.notice) && (found.ask.inputs.length > 0 || (s.notice && found.ask.choices.length > 0))));
}

/** The same question, by what it asks for and what there is to choose. Not by all its words: a clock runs down, a button to send it again wakes up. */
function sameQuestion(a, b) {
  if (!a || !b) return false;
  const still = (text) => text.replace(/\d+(:\d\d|\W{0,3}(?=(s|sec|seconds?|min|minutes?)\b))/gi, "#");
  const inputs = (x) => JSON.stringify([x.ask.show, x.ask.inputs.map((i) => i.label)]);
  const names = (x) => x.ask.choices.map((c) => still(c.label));
  const [one, two] = [names(a), names(b)];
  return inputs(a) === inputs(b) && (a.ask.kind === b.ask.kind || one.length > 0) &&
    (one.every((n) => two.includes(n)) || two.every((n) => one.includes(n))) && Boolean(one.length) >= Boolean(two.length && a.ask.kind !== "wait");
}
const sameAsk = (a, b) => a?.documentId === b?.documentId && sameQuestion(a, b);

/** Wait for the page to show something other than `found`, and to have settled on it. False if it did not in time. */
const EMPTIED_LOOKS = 20; // about 8 s
const TURNED_DOWN = /\b(wrong|incorrect|invalid|try again|mistake|falsch|ung[üu]ltig|erneut|incorrecte?|invalide|erron[ée]e?|r[ée]essaye[rz]|incorrect[oa]|inv[áa]lid[oa]|int[ée]ntalo|errat[oa]|non valid[oa]|riprova|onjuist|ongeldig|opnieuw|felaktig|fel svar|forkert|nieprawid[łl]ow\w*|b[łl][ęe]dn\w*|nespr[áa]vn\w*)(?![\p{L}])|\b(not|n.t) (match|recogni[sz]ed?|correct|valid|right)|正しくありません|間違|错误|錯誤|틀|неверн/iu;

async function wentOn(tabId, found, ms, stop = () => false, answered = false) {
  const until = Date.now() + ms;
  const words = found.seen.words;
  let gone = 0;
  let back = 0;
  while (Date.now() < until && !stop()) {
    const now = await originOf(tabId);
    if (!now) return true;
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    const asks = await readAsk(tabId, now.origin);
    gone = tab?.status === "complete" && !sameAsk(asks, found) ? gone + 1 : 0;
    if (gone >= 3) return true;
    // The same question, and the page says that it was wrong: no need to wait for more. A box that is only empty may
    // be a slow page at work, so that takes longer: a right answer given twice can lock an account.
    const told = answered && !gone && asks?.seen.words.some((w) => TURNED_DOWN.test(w) && !words.includes(w));
    back = told || (answered && !gone && tab?.status === "complete" && !asks.holds) ? back + 1 : 0;
    if (back >= (told ? 3 : EMPTIED_LOOKS)) return false;
    await pause(400);
  }
  return false;
}

/**
 * Tell the broker that the page went on, until it has taken that in. A quick page is ahead of the question itself,
 * which takes a moment to reach the broker: said only once, that was lost, and the phone went on asking for nothing.
 */
async function sayItWentOn(request, stop) {
  while (!stop()) {
    const heard = await tellHost({ type: "agent_moved", request }).catch(() => null);
    if (heard?.known) return;
    await pause(400);
  }
}

/** Press the choice the owner made, as they saw it. "pressed", "changed" (nothing was sent on: the page is no longer as they saw it), or "stuck". */
async function pressPick(tabId, origin, found, id) {
  const { label } = found.ask.choices.find((c) => c.id === id) ?? {};
  if (!label) return "changed";
  for (let tried = 0; tried < 12; tried += 1) {
    if (!(await stillOn(tabId, origin))) return tried > 0 ? "pressed" : "changed";
    let result;
    try {
      [{ result }] = await inPage({ target: { tabId, documentIds: [found.documentId] }, func: onPage, args: [origin, "pick", { sum: found.sum, body: found.body, id, label, tried: Math.min(tried, 4) }] });
    } catch {
      return tried > 0 ? "pressed" : "changed"; // choosing it was enough: that page is gone
    }
    if (!result || result.changed) return "changed";
    if (result.did === "pressed") return "pressed";
    if (result.blocked) return "stuck";
    await pause(tried ? 400 : 1000); // what comes up with the choice may take a moment
  }
  return "stuck";
}

/** Why an answer was not sent on, for the agent. Fixed words, never the page's. */
const NOT_SENT = {
  address: "The form would have put the answer into the page's address, so it was stopped",
  changed: "The page changed as the answer was typed, so its button was not pressed",
  incomplete: "The page's own check stopped it: something else is missing or has to be ticked",
  asleep: "The page kept its button switched off",
};

/** Type the owner's answers and send them on, if the page then still says what they saw. Answers why not, or "". */
async function answerPage(tabId, origin, found, answers) {
  const at = { tabId, documentIds: [found.documentId] };
  const [{ result }] = await inPage({ target: at, func: onPage, args: [origin, "fill", { answers, sum: found.sum }, { submit: true }] });
  if (result?.refused === "not_that") throw new Error("the page has a list or a date there, and the user's answer is not one of its entries, so nothing was filled. Ask again with fill=step");
  if (!result?.filled?.length) throw new Error("the page changed meanwhile, so nothing was filled. Ask again with fill=step");
  // Boxes for one digit each nearly always send it on by themselves.
  if (result.auto && (await wentOn(tabId, found, 4000))) return "";
  await pause(600); // what comes up with the typing may take a moment
  for (let tried = 0; tried < 10; tried += 1) {
    await pause(400);
    let did;
    try {
      [{ result: did }] = await inPage({ target: at, func: onPage, args: [origin, "send", { seen: found.seen, button: found.button, to: found.to }] });
    } catch {
      return ""; // that page is gone: it has sent it on
    }
    if (!did || did.gone || did.sent) return "";
    if (did.changed) return "changed";
    if (did.blocked) return did.blocked;
  }
  return "asleep";
}

/**
 * The page wants something at this step that is neither a password nor a plain
 * code: put it to the owner. Answers false where it cannot be asked, having
 * told the agent nothing.
 */
async function askInItsWords(wish, found, at, done, before, more = {}) {
  // Answered already, and the page asks just the same: it turned that down. The phone says so; twice is enough, as sites lock accounts.
  const again = Boolean(wish.told) && found.ask.inputs.length > 0 && sameQuestion(found, wish.told);
  if ((again && wish.turnedDown >= 1) || (found.ask.inputs.length > 0 && wish.answers >= MOST_ANSWERS)) {
    await done("not_accepted", `${before}The page asks the same again, so it most likely turned the user's answers down. Do not ask again by yourself: sites lock accounts after a few wrong answers. Tell the user.`);
    return true;
  }
  if (again) wish = { ...wish, turnedDown: (wish.turnedDown ?? 0) + 1 };
  const step = await tellHost({ type: "agent_step", request: wish.id, url: `${at}/`, ask: found.ask, ...more, ...(again ? { again } : {}) }).catch(() => null);
  if (step?.final) {
    // Nothing may be typed into this tab (asked from agent-auth's own page): said as it is, and the end of it.
    await done(before ? "not_accepted" : "nothing_filled", `${before}${step.detail}.`);
    return true;
  }
  if (step?.status !== "ok") return false;
  const tab = await chrome.tabs.get(wish.tabId);
  const way = more.offer ? { ...wish.way, agreed: more.offer } : undefined;
  await askAndFill({ ...wish, origin: at, methods: step.methods, way, found }, tab, { origin: at, url: `${at}/` }, done, before);
  return true;
}

/** After a step of its own the page shows the next one: a code, another question, or nothing more. */
async function nextOnPage(wish, tabId, done, before, sent) {
  pointedOut.delete(tabId); // that was for the page before
  const now = await originOf(tabId);
  if (now && (await mayTouch(now.origin))) {
    const at = now.origin;
    const shows = await watch(tabId, at, DRAW_MS, (d) => (d.length ? d : null)) ?? [];
    if (shows.some((d) => d.code)) {
      const step = await tellHost({ type: "agent_step", request: wish.id, url: `${at}/`, sent }).catch(() => null);
      if (step?.status === "ok") {
        return askAndFill({ ...wish, origin: at, methods: step.methods, way: undefined, found: undefined }, await chrome.tabs.get(tabId), { origin: at, url: `${at}/` }, done, before);
      }
      if (step?.final) return done("not_accepted", `${before}The page now asks for a code. ${step.detail}.`);
    } else if (!shows.some((d) => d.password)) {
      const found = await readAsk(tabId, at);
      if ((await isStep(tabId, at, found, wish.entered)) && (await askInItsWords({ ...wish, tabId }, found, at, done, before))) return;
    }
  }
  if (now && now.origin !== wish.origin) return await done("unconfirmed", `${before}The tab then went to another address, so how that ended is not known. Look at the tab.`);
  await done("filled", `${before}The page no longer asks for that. That alone does not show that it is signed in: look at the page. If it asks for one more thing, such as new terms to accept, ask with fill=step. Do not send the login again.`);
}

/**
 * Ask the phone for what the wish names, put it into the tab and tell the
 * agent how it went. When a password is followed by a page that asks for a
 * code this approval did not cover, that is asked for in the same way, once,
 * before the agent hears anything.
 */
async function askAndFill(wish, tab, site, done, before = "") {
  const tabId = tab.id;
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, privately: wish.privately === true, closed: () => (wish.privately ? wish.givenUp() : takenBack(wish, CLOSED)) };
  job = mine;
  badge(tabId, ask.code);
  let values = {};
  let over = false;
  try {
    const shown = wish.privately ? await topDocument(tabId) : null; // the page the phone is about to name
    if (wish.found) {
      // The page may go on by itself, as when the owner approves in the site's own app: then there is nothing left to ask.
      wentOn(tabId, wish.found, HOLD_ASK_MS, () => over).then((moved) => moved && sayItWentOn(wish.id, () => over));
    }
    // What the page calls the fields that the agent pointed out: the owner sees that, and only that is filled.
    // Names are for the page they were given for; a code asked for after the login is another one.
    if (before && !wish.found && !wish.fields?.code) pointedOut.delete(tabId);
    const pointed = wish.fields && !wish.found && pointedOut.has(tabId) ? await namedOn(tabId, site.origin) : null;
    const [next] = (!wish.found && nextStep(await look(tabId, site.origin), wish.methods.includes("password") ? { username: "?", password: "?" } : { otp: "?" }, false)) || [];
    const away = next?.away ?? "";
    const answer = await callHost({
      type: "fill",
      ...(away ? { sends_to: away } : {}),
      ...(pointed ? { fields: { parts: pointed.parts, differs: pointed.differs } } : {}),
      url: site.url,
      page: pathOf((await chrome.tabs.get(tabId)).url),
      account: wish.account,
      methods: wish.methods,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
    }).finally(() => {
      over = true;
    });
    if (answer.status === "moved_on" || answer.status === "picked") {
      const { found } = wish;
      const label = found.ask.choices.find((c) => c.id === answer.picked)?.label ?? "";
      if (answer.status === "picked") {
        const did = await pressPick(tabId, site.origin, found, answer.picked);
        if (did === "changed") {
          // Something else shows now, perhaps because of the choice itself: terms, a price, one more box. The owner has not seen that.
          const now = wish.notice ? null : await readAsk(tabId, site.origin);
          if (now && (await askInItsWords({ ...wish, tabId }, now, site.origin, done, before, { again: true }))) return;
        }
        if (did !== "pressed") {
          Object.assign(mine, { status: "failed", detail: "What you chose could not be pressed on the page." });
          return await done("failed", `${before}The user chose how to go on, but ${did === "changed" ? "the page had changed" : "the page did not take it, perhaps because something else has to be filled in or ticked first"}. Nothing was sent on. Look at the page, then ask again with fill=step. Do not send the login again.`);
        }
        if (!(await wentOn(tabId, found, MOVED_MS)) && found.ask.kind !== "wait") {
          Object.assign(mine, { status: "done", detail: "What you chose was pressed, but the page still shows the same." });
          return await done("not_accepted", `${before}The user chose how to go on, and that was pressed, but the page still shows the same. Look at it before anything else. Do not send the login again.`);
        }
      }
      Object.assign(mine, { status: "done", detail: "The agent asked. The page went on." });
      if (wish.notice) return await done("answered", "");
      // A code that a site sends cannot be worked out on the phone; one from an app can.
      return await nextOnPage(wish, tabId, done, `${before}${answer.status === "picked" ? "The user chose how to go on, and that was pressed. " : ""}`, answer.status === "picked" && !/\bapp\b|authenticat/i.test(label));
    }
    if (answer.status === "text_instead") {
      const way = wish.way ?? { pressed: [], sent: false, agreed: null, opening: true };
      const got = await haveItTexted(tabId, site.origin, way);
      const at = got?.at ?? site.origin;
      const step = got && (await tellHost({ type: "agent_step", request: wish.id, url: `${at}/`, offer: got.offer }).catch(() => null));
      if (step?.status === "ok") {
        const now = await chrome.tabs.get(tabId);
        const next = { ...wish, found: undefined, origin: at, methods: step.methods, way: got.offer ? { ...way, agreed: got.offer } : undefined };
        return await askAndFill(next, now, { origin: at, url: `${at}/` }, done, got.offer ? before : `${before}The user had the site text the code. `);
      }
      Object.assign(mine, { status: "failed", detail: "The text option could not be chosen on the page. The agent was told to do it." });
      await done("text_me", `${before}The user wants the site to text them a code, and has agreed to being texted, but that could not be done automatically${STUCK_SAID[way.stuck] ? ` (${STUCK_SAID[way.stuck]})` : ""}. ${howToGoOn(way.stuck)}`);
      return;
    }
    if (answer.status !== "approved" && wish.found?.ask.inputs.length) {
      // An earlier answer may still stand in the page, where the owner was asked once more.
      await inPage({ target: { tabId, documentIds: [wish.found.documentId] }, func: onPage, args: [site.origin, "wipe"] }).catch(() => {});
    }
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
      { origin: site.origin, account: wish.account, methods: wish.methods, nonce: ask.nonce, code: ask.code, inputs: wish.found?.ask.inputs.map((i) => i.id) },
      keys,
      Math.floor(Date.now() / 1000),
    );
    if (wish.found) {
      const { found } = wish;
      let why = "";
      if (found.ask.inputs.length) {
        const answers = opened.answers ?? { [found.ask.inputs[0].id]: opened.otp };
        if (!(await stillOn(tabId, site.origin))) throw new Error("the tab left the site meanwhile, so nothing was filled");
        why = await answerPage(tabId, site.origin, found, answers);
      }
      const moved = !why && (await wentOn(tabId, found, MOVED_MS, undefined, found.ask.inputs.length > 0));
      if (why === "changed") {
        // Something came up as the answer was typed: terms, a price. The owner sees that first, as it stands now.
        const now = await readAsk(tabId, site.origin);
        if (now && (await askInItsWords({ ...wish, answers: (wish.answers ?? 0) + 1, tabId }, now, site.origin, done, before))) return;
      }
      if (!moved && found.ask.inputs.length) {
        const [{ result: left } = {}] = await inPage({ target: { tabId, documentIds: [found.documentId] }, func: onPage, args: [site.origin, "wipe"] }).catch(() => []);
        why ||= left?.why ?? "";
      }
      Object.assign(mine, { status: "done", detail: why ? "Your answer was not sent on." : "The agent asked. Your answer was put into the page." });
      const said = found.ask.inputs.length ? "The user's answer was filled in and sent on. " : "The user says that it is done. ";
      if (!moved && !found.ask.inputs.length) return await done("not_accepted", `${before}${said}But the page still waits for it: that can take a moment, or the link was opened on another device. Look at the page. If it still waits, ask again with fill=step. Do not send the login again.`);
      const told = found.ask.inputs.length ? { told: found, answers: (wish.answers ?? 0) + 1 } : {};
      if (why) return await done("not_accepted", `${before}The user answered, but it was not sent on. ${NOT_SENT[why] ?? NOT_SENT.changed}. Look at the page and tell the user. Do not send the login again.`);
      if (!moved) {
        const now = await readAsk(tabId, site.origin);
        if (now && (await askInItsWords({ ...wish, ...told, tabId }, now, site.origin, done, before))) return;
        return await done("not_accepted", `${before}${said}The page still shows the same, so it most likely turned that down. Look at it and tell the user. Do not send the login again.`);
      }
      return await nextOnPage({ ...wish, ...told }, tabId, done, before + said, false);
    }
    values = await toFill(opened);
    if (wish.privately) {
      if (values.password) wish.secrets.push(values.password);
      if (wish.over()) return;
      if ((await topDocument(tabId)) !== shown) throw new Error("the page changed while the owner was asked, so nothing was filled");
    }
    const filled = [];
    // Where a value may go now: the approved site, and for a code after the password also what the owner linked.
    const here = async () => {
      const now = (await originOf(tabId))?.origin;
      const linked = values.password === undefined && filled.includes("password") && opened.codeOrigins?.includes(now);
      return now === site.origin || (linked && (await mayTouch(now))) ? now : null;
    };
    // The tab may have moved on while the phone was asked: fill it only if it is still on the approved site.
    if (!(await stillOn(tabId, site.origin))) throw new Error("the tab left the site meanwhile, so nothing was filled");

    let refused = null;
    const until = Date.now() + STEP_MS;
    let idle = 0;
    let from; // the page that the last value was sent from
    while ((values.password !== undefined || codeNow(values) !== undefined) && Date.now() < until) {
      if (wish.privately && wish.over()) break;
      // What still waits belongs to this visit to this site: elsewhere, even for a moment, ends it.
      const at = await here();
      if (!at) break;
      // framesOf, inside look, sends nothing to a tab or frame that is anywhere but on that address.
      const shows = await look(tabId, at);
      const step = nextStep(shows, values, filled.includes("password"));
      if (step?.[1].code !== undefined && values.otp === undefined) {
        const ms = waitForNextCode(values.codes, Date.now());
        if (ms > 0) {
          await pause(ms);
          continue; // and look again
        }
      }
      if (!step) {
        // Signed in without being asked for the code, as on a computer the site remembers: do not sit it out.
        const done = filled.includes("password") && (await chrome.tabs.get(tabId)).status === "complete" && shows.length > 0 && !shows.some((d) => d.signIn);
        idle = done ? idle + 1 : 0;
        await noteSignedIn(wish, tabId, shows, 1);
        if (idle >= 14) break;
        await pause(250);
        continue;
      }
      const [doc, what] = step;
      from = shows[0].documentId;
      let result = null;
      try {
        [{ result }] = await inPage({ target: { tabId, documentIds: [doc.documentId] }, func: onPage, args: [at, "fill", what, { submit: true, away, ...(pointed && !filled.length ? { pointed: pointed.parts } : {}) }] });
      } catch (e) {
        // Gone between the look and the fill: look again. Not answering: it may have been filled, so never again.
        if (/not answering/.test(String(e?.message))) throw e;
      }
      if (result?.refused) {
        refused = result.refused;
        break;
      }
      // The button was named for this page. The next may use the same name for another.
      if (result?.filled?.length && pointedOut.has(tabId)) pointedOut.set(tabId, { ...pointedOut.get(tabId), button: undefined });
      for (const kind of result?.filled ?? []) {
        filled.push(kind);
        // Each value goes into a page once. A step that comes round again was turned down.
        if (kind === "code") delete values.codes, delete values.otp;
        else delete values[kind];
      }
      if (result?.filled?.length && !result.submitted && !filled.includes("password")) break; // a code with nothing to press
      if (values.password === undefined && codeNow(values) === undefined) break;
      await pause(250);
    }

    let status = "filled";
    let said;
    if (filled.length === 0) {
      status = "nothing_filled";
      said = refused === "no_way_on"
        ? "Nothing was filled: the page has no form and no sign-in button any more."
        : refused === "changed"
        ? "Nothing was filled: the fields you named are not the same any more as when the user was asked. Look at the page and ask again."
        : refused === "away"
        ? AWAY_SAID
        : refused === "no_name"
        ? "Nothing was filled: the page has a password field, but no field for the username was found."
        : "Approved, but there was no field for it on the page any more. Nothing was filled.";
    } else {
      said = `Filled the ${[...new Set(filled)].join(" and ")} and pressed on.`;
      if (values.password !== undefined) {
        status = "not_accepted";
        said = refused === "away" ? `Filled the username and sent it on. The password was not: ${AWAY_SAID.slice(AWAY_SAID.indexOf("that form"))}` : "Filled the username and sent it on, but no password field followed. The site may not know that username, or wants something else first: look at the page. If it does show a password box, ask again and name that box and its button in `fields`. The password was not used and is no longer held.";
      } else {
        const [ended, words, asks, ways] = await howItWent(tabId, (await here()) ?? site.origin, filled.at(-1) !== "code", from, wish);
        status = ended;
        if (asks && ended === "not_accepted") {
          // Mistyped, too old, or a second one is wanted: the owner is asked again, in this same request. The broker counts.
          values = {};
          const step = await tellHost({ type: "agent_step", request: wish.id, url: `${asks}/`, again: true }).catch(() => null);
          if (step?.status === "ok") {
            const now = await chrome.tabs.get(tabId);
            return await askAndFill({ ...wish, origin: asks, methods: step.methods, way: undefined, found: undefined }, now, { origin: asks, url: `${asks}/` }, done, `${before}${said} The page asked for a code again. `);
          }
        } else if (asks && filled.includes("password")) {
          values = {};
          // Where the page asks how to send a code, the owner is shown what it says about a text before one is sent.
          const way = ways ? { pressed: [], sent: false, agreed: null } : undefined;
          const offer = ways ? (await haveItTexted(tabId, asks, way))?.offer : undefined;
          const found = ways ? await readAsk(tabId, asks) : null;
          if (found?.ask.choices.length && (await askInItsWords({ ...wish, tabId, way, entered: true }, found, asks, done, `${said} The page then asked how to send a code. `, offer ? { offer } : {}))) return;
          const step = ways && !offer ? null : await tellHost({ type: "agent_step", request: wish.id, url: `${asks}/`, offer }).catch(() => null);
          if (step?.status === "ok") {
            const now = await chrome.tabs.get(tabId);
            return await askAndFill({ ...wish, origin: asks, methods: step.methods, entered: true, way: way && { ...way, agreed: offer } }, now, { origin: asks, url: `${asks}/` }, done, `${said} The page then asked ${ways ? "how to send a code" : "for a code"}. `);
          }
        }
        if (ended === "filled" && !asks) {
          values = {};
          const at = (await originOf(tabId))?.origin;
          const found = at && (await mayTouch(at)) ? await readAsk(tabId, at) : null;
          const entered = wish.entered || filled.includes("password");
          if ((await isStep(tabId, at, found, entered)) && (await askInItsWords({ ...wish, tabId, entered }, found, at, done, `${before}${said} The page then asked for something else. `))) return;
        }
        said += ` ${words}`;
      }
    }
    Object.assign(mine, { status: "done", detail: `The agent asked. ${before}${said}` });
    await done(status, before + said);
  } catch (e) {
    const why = e instanceof AnswerError ? `the answer did not check out (${e.message})` : wentWrong(e);
    Object.assign(mine, { status: "failed", detail: `The agent asked to fill this page. It did not finish: ${why}.` });
    await done("failed", `${before}The fill did not finish: ${why}.`);
  } finally {
    values = {};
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

/**
 * Remove this browser's older cookies that would hide a handed-over one: the
 * same name on this site under another domain or path. A site reads whichever
 * comes first, so a signed-out cookie left behind can win over the new session.
 */
async function dropShadows(cookies, origin) {
  for (const { name } of cookies) {
    // What the site's front page would be sent, and what only its deeper pages would (those win there).
    const deeper = (await chrome.cookies.getAll({ domain: new URL(origin).hostname, name })).filter((c) => c.domain.replace(/^\./, "") === new URL(origin).hostname);
    for (const old of [...(await chrome.cookies.getAll({ url: `${origin}/`, name })), ...deeper]) {
      const same = (c) => c.name === old.name && c.path === old.path && (c.domain ? `.${c.domain}` === old.domain : old.hostOnly);
      if (cookies.some(same)) continue; // about to be replaced
      const host = old.domain.replace(/^\./, "");
      await chrome.cookies.remove({ url: `${old.secure ? "https" : new URL(origin).protocol.slice(0, -1)}://${host}${old.path}`, name }).catch(() => {});
    }
  }
}

/** Wait for the tab to finish loading whatever it is loading. True if it did in time. */
async function settled(tabId) {
  const until = Date.now() + LOAD_MS;
  const began = Date.now() + 300; // a navigation gets this long to begin
  let loading = false;
  while (Date.now() < until) {
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      return false;
    }
    loading ||= tab.status === "loading";
    if (tab.status === "complete" && (loading || Date.now() >= began)) return true;
    await pause(25);
  }
  return false;
}

/** On to where a sign-in ended up, if that is on this address; otherwise look at the same page again. */
async function goTo(tabId, origin, url) {
  let landed = null;
  try {
    landed = new URL(url);
  } catch {
    landed = null;
  }
  const bare = (at) => String(at).split("#")[0];
  const same = landed && bare(landed.href) === bare((await chrome.tabs.get(tabId)).url);
  if (landed && landed.origin === origin) await chrome.tabs.update(tabId, { url: landed.href });
  if (landed && landed.origin === origin && !same) return;
  if (same) await pause(200); // an address that differs only after the "#" loads nothing by itself
  await chrome.tabs.reload(tabId);
}

/**
 * The address the tab is on, if that is the approved one or another of the same site that this extension may look at;
 * else null. `site` is what the broker says was registered ("ebay.com"), or "" where nothing but the address counts.
 */
async function onSite(tabId, origin, site) {
  const now = (await originOf(tabId))?.origin;
  if (!now || now === origin) return now ?? null;
  return isOf(site, new URL(now).hostname) && (await mayTouch(now)) ? now : null;
}

const isOf = (site, host) => Boolean(site) && (host === site || host.endsWith(`.${site}`));

/**
 * What the tab shows after a sign-in: { at, asking, second, wants, broken, signedIn, silent }.
 *
 * A page that asks to sign in, be it for the name only, did not take it. One that asks for a code, or how to send one,
 * took the login and is not done. And a page that asks for nothing is signed in only if something on it says so.
 * Pages that draw themselves with JavaScript show nothing at first, so each has to hold for a second.
 */
/** "Signed in" is only said of a page that has looked so for about five seconds: a question may open over it a moment late. */
const SURE_LOOKS = 20;
/**
 * Fewer where agent-auth's own browser has already seen this session's page to its end, once the page here has had answers
 * to as many calls as it had there: one of those can bring the question, and may take longer here.
 */
const SURE_LOOKS_AFTER = 4;
const SURE_LOOKS_TWICE = 10; // where only the private window has seen it: that cannot tell all that a page still waits for
const FIRST_CALLS_MS = 2_500; // the calls a page begins with. What comes later the private window has been watched for

/** Runs in the page. The addresses it has called and had an answer from; auth/detect.py counts the same way. */
function callsAnswered() {
  return new Set(performance.getEntriesByType("resource").filter((e) => ["fetch", "xmlhttprequest"].includes(e.initiatorType)).map((e) => e.name.split("?")[0])).size;
}

/** `calls`: how many addresses agent-auth's own browser saw answered, or firstCalls() of the same page in the private window. */
async function hadItsAnswers(tabId, calls) {
  if (Array.isArray(calls)) {
    const had = await firstCalls(tabId, Number.MAX_SAFE_INTEGER);
    const left = [...(had ?? [])];
    return had !== null && calls.every((call) => left.includes(call) && left.splice(left.indexOf(call), 1));
  }
  const [top] = await inPage({ target: { tabId }, func: callsAnswered }).catch(() => []);
  return Number.isInteger(top?.result) && top.result >= calls;
}

/**
 * The addresses that the tab's page called within its first `ms` and had an answer from, each as often as it did. Null: not
 * known. A page's list has no sockets, event streams, or calls that are still open, and none of its frames or workers.
 */
async function firstCalls(tabId, ms) {
  const [top] = await inPage({
    target: { tabId },
    args: [ms],
    func: (ms) => {
      const all = performance.getEntriesByType("resource");
      if (all.length >= 250 || document.readyState !== "complete") return null; // a page keeps a list of 250, and no more
      return all.filter((e) => ["fetch", "xmlhttprequest"].includes(e.initiatorType) && e.startTime < ms).map((e) => e.name.split("?")[0]);
    },
  }).catch(() => []);
  return top?.result ?? null;
}

const looksSignedIn = (stands) => stands.some((s) => s.signedIn) && !stands.some((s) => s.second || s.shut); // one frame's "Log out" does not outvote another's doubt

/**
 * The private window is looked at from the moment the login is in, first for what a fill has to know. Looks at which its
 * page was signed in count for judge() too, if they were all at one page. `looks`: how many of judge's this one is worth.
 */
async function noteSignedIn(wish, tabId, documents, looks) {
  const { seen } = wish;
  if (!seen) return;
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const page = `${documents[0]?.documentId} ${tab?.url}`;
  const signedIn = tab?.status === "complete" && documents.length > 0 && !documents.some((d) => d.signIn || d.code) && looksSignedIn(await standingOf(tabId, documents));
  seen.looks = signedIn ? (seen.page === page ? seen.looks : 0) + looks : 0;
  seen.page = page;
}

async function judge(tabId, origin, site, secondStep, slow = SLOW_MS, calls = null, seen = null) {
  const most = Date.now() + slow;
  let until = Date.now() + RESULT_MS;
  const v = { at: null, asking: false, second: false, wants: "", broken: false, signedIn: false };
  let calm = 0;
  let second = 0;
  let sure = null;
  let soon = 0; // looks begun after the page had had its answers: what it does with the last one takes it a moment
  let away = 0;
  while (Date.now() < until) {
    const at = await onSite(tabId, origin, site);
    if (at !== v.at) calm = second = soon = 0;
    if (at !== v.at && sure !== null) sure = 0;
    v.at = at;
    away = at ? 0 : away + 1;
    if (away >= 12) break;
    const loading = (await chrome.tabs.get(tabId).catch(() => null))?.status === "loading";
    if (loading) until = Math.min(most, Date.now() + RESULT_MS);
    const had = !secondStep && (Number.isInteger(calls) || Array.isArray(calls)) && !loading && (await hadItsAnswers(tabId, calls));
    const documents = at ? await look(tabId, at) : [];
    v.broken = documents.some((d) => d.broken);
    const stands = await standingOf(tabId, documents);
    v.signedIn = looksSignedIn(stands);
    // What was seen of this very page before counts, less the looks that every page gets here.
    if (sure === null) sure = seen && seen.page === `${documents[0]?.documentId} ${(await chrome.tabs.get(tabId).catch(() => null))?.url}` ? Math.min(seen.looks, SURE_LOOKS - SURE_LOOKS_AFTER) : 0;
    sure = v.signedIn ? sure + 1 : 0;
    soon = v.signedIn && had ? soon + 1 : 0;
    v.asking = documents.some((d) => d.signIn);
    v.silent = loading && (v.asking || !documents.length); // what is left of the page before says nothing
    v.wants = stands.find((s) => s.wants)?.wants ?? (documents.some((d) => d.code) ? "a code" : "");
    // Security settings read much like the question itself. On a page like that, it is only a question if the broker met one too.
    const asked = stands.some((s) => s.second && (!(s.leaves || s.full) || secondStep)) || documents.some((d) => d.code || (d.texts && !stands.some((s) => s.leaves)));
    second = !v.asking && asked ? second + 1 : 0;
    calm = !v.asking && !second && documents.some((d) => d.text > 0) ? calm + 1 : 0;
    if (second >= 5 || (!secondStep && (sure >= SURE_LOOKS || soon >= (Array.isArray(calls) ? SURE_LOOKS_TWICE : SURE_LOOKS_AFTER))) || calm >= (v.broken ? 5 : 20)) break; // the rest may still be on its way
    await pause(250);
  }
  v.second = second > 0;
  if (calm || second) v.asking = v.silent = false;
  if (v.at && !calm && !second && !v.asking) v.silent = true; // nothing that could be read
  if (v.silent) v.asking = false;
  return v;
}

/** Whether this browser's own tab took a session that was put into it: { status, said, good, asking }. */
async function tookIt(tabId, origin, site, answer) {
  // Not loaded in time: a login form may not have drawn yet, so no password box proves nothing.
  if (!(await settled(tabId))) return { status: "failed", said: "The session was set, but the page did not finish loading in time, so whether the site took it is not known. Look at the page before filling." };
  const bare = (url) => String(url).split("#")[0];
  const other = answer.landed && bare((await chrome.tabs.get(tabId).catch(() => null))?.url) !== bare(answer.landed);
  const v = await judge(tabId, origin, site, answer.second_step, SLOW_MS, other ? null : answer.signed_in_after_calls);
  if (!v.at) return { status: "failed", said: "The session was set, and the site then sent the tab on to another address, so whether it is signed in there is not known. Look at the page before asking again." };
  if (v.silent) return { status: "failed", said: "The session was set, but the page did not finish loading in time, so whether the site took it is not known. Look at the page before asking again." };
  if (v.asking) return { status: "not_accepted", asking: true, said: "The site did not accept the handed-over session: the page still asks to sign in. Some sites tie a session to the browser that made it. Use fill_in_my_browser instead." };
  if (v.second || (answer.second_step && !v.broken && !v.signedIn)) {
    const wants = (/question|link/.test(v.wants) ? v.wants : answer.wants || v.wants) || "something more";
    return { status: "second_step_needed", said: `Not signed in yet: the site took the login and now wants ${wants}. Tell the user. Do not choose how a code is sent, and do not enter one. Once the user has chosen how to get the code, fill_in_my_browser with fill=phone_code asks their phone for it.` };
  }
  if (v.broken) return { status: "failed", said: "The session was set, but the site then showed an error page, so whether it is signed in is not known. Look at the page and tell the user before asking again." };
  if (answer.second_step) return { status: "unconfirmed", good: true, said: "The site took the login and then wanted a second step. The page now looks signed in, but that step was not seen to finish. Look at the page before going on." };
  if (!v.signedIn) return { status: "unconfirmed", good: true, said: "It is not known whether this is signed in: the page no longer asks for a login, but it does not clearly show that it is signed in. It may be refusing, or want something more. Look at the page before going on, and tell the user what it says if it is not signed in." };
  return { status: "signed_in", good: true, said: "Chrome is signed in on that site, and the tab has moved on. No password was put into the page. Should the page still ask for something, the sign-in is not finished: tell the user what it asks." };
}

/** How the sign-in in the private window can end short of a page to look at. The agent cannot see that page, so nothing here sends it there. */
const PRIVATE_ENDS = {
  not_accepted: "the site did not take what was filled in, or wants something else first (a captcha, a box to tick). Do not ask again by yourself: repeated wrong logins lock accounts. Tell the user",
  nothing_filled: "the form was gone by the time the user answered, so nothing was filled",
  text_me: "the user wanted the code texted, but how to ask that page for it was not found",
};

const UNSEEN_COOKIES = "Part of what the site set may be hidden from agent-auth: the user opens the agent-auth extension's options page once and presses “Allow all cookies” under Let the agent ask.";
const MOST_NOTICES = 3; // one after the other, before the form
const NOTICE_CHOICES = 3; // "Accept", "Decline" and one more; a page with more to press is a page of its own

/**
 * A page that wants a yes before it shows its sign-in form, in its own words, as readAsk has them; else null.
 * `sure`: a password box is there already, out of sight. Without one it is only a page with little to press on it.
 */
async function noticeOn(tabId, origin, documents, sure = true) {
  if (!documents.length || documents.some((d) => d.signIn || d.code || d.broken) || (sure && !documents.some((d) => d.behind))) return null;
  // Signed in already: what is out of sight there is the box for a new password.
  if ((await standingOf(tabId, documents)).some((s) => s.signedIn || s.leaves)) return null;
  const found = await readAsk(tabId, origin);
  return found?.ask.kind === "ways" && !found.ask.inputs.length && found.ask.choices.length <= NOTICE_CHOICES ? found : null;
}

/** The page of the same address that led to the one in the tab, or "". Some sites show their form only to who comes from there. */
async function cameFrom(tabId, origin) {
  const [top] = await inPage({ target: { tabId }, func: () => document.referrer }).catch(() => []);
  try {
    return new URL(top.result).origin === origin ? top.result : "";
  } catch {
    return "";
  }
}

/**
 * Sign in in a window of this extension's own that the agent cannot look into (private_window.js), then bring the
 * session to the tab. For a site that turns agent-auth's own browser away. The owner is asked for this by itself.
 *
 * A notice to accept before the form is shown is put to the owner first, in the site's words.
 *
 * False if this is no such case, and nothing was done or said: no form in the person's own tab either, or the owner's
 * rules keep the password out of this browser. Never falls back to the tab the agent can read.
 */
async function signInPrivately(wish, tab, site, done, why, status = "failed") {
  const now = await chrome.tabs.get(tab.id).catch(() => null);
  // Boxes that the agent named were found fit in this tab already.
  if (!now) return false;
  const hasForm = Boolean(wish.fields) || Boolean(await watch(tab.id, site.origin, DRAW_MS, async (documents) => documents.some((d) => d.signIn) || noticeOn(tab.id, site.origin, documents)));
  if (!hasForm) return false;
  const allowed = await isAllowed();
  const step = await tellHost({ type: "agent_window", request: wish.id, url: now.url, allowed: false }).catch(() => null);
  if (step?.status !== "ok") return false;
  const ended = async (status, said, good = false) => {
    if (job?.agent) Object.assign(job, { status: good ? "done" : "failed", detail: `The agent asked to sign this browser in. ${said}` });
    await done(status, said);
    return true;
  };
  const unasked = /phone was not asked/.test(why) ? "" : " The phone was not asked for that.";
  if (!allowed) {
    return ended(status, `${why} agent-auth could sign in there in a private (Incognito) window of its own, which the agent cannot see, but Chrome has not been told to allow that. ${INCOGNITO_OFF}${unasked}`);
  }
  // A site shares its cookies between its addresses, and Chrome shows an extension only those of addresses it was given.
  const { protocol } = new URL(site.origin);
  if (step.site && !(await chrome.permissions.contains({ origins: [`${protocol}//*.${step.site}/*`] }))) {
    return ended(status, `${why} agent-auth could sign in there in a private window of its own, but is allowed on only a part of that site. The user adds *.${step.site} on the agent-auth extension's options page, under Let the agent ask.${unasked}`);
  }
  const begun = await tellHost({ type: "agent_window", request: wish.id, url: now.url, allowed: true }).catch(() => null);
  if (begun?.status !== "ok") return ended(status, `${why} ${begun?.detail ?? "agent-auth did not answer"}.`);
  const isOurs = (host) => host === new URL(site.origin).hostname || isOf(begun.site, host);
  let own;
  try {
    own = await PrivateWindow.open(begun.url, { host: new URL(site.origin).hostname, site: begun.site });
  } catch (e) {
    return ended(status, `${why} The private window that agent-auth uses for such sites could not be used: ${wentWrong(e)}.${unasked}`);
  }
  let clean = true;
  let shut = false;
  const shutIt = async () => {
    if (!shut) clean = await own.close();
    shut = true;
  };
  const say = async (status, said, good) => {
    await shutIt();
    return ended(status, clean ? said : `${said} What the private window held could not all be removed: the user should close every Incognito window of this Chrome.`, good);
  };
  const failed = (said) => say("failed", own.lost ? `${own.lost}. Nothing was brought to the tab.` : `In the private window ${said}. Nothing is signed in.`);
  // At once, so that nothing stays on the phone for a window that is on its way out.
  own.onLost = () => takenBack(wish, `${own.lost}. Nothing was brought to the tab.`);
  inPrivate = { tabId: tab.id, stop: (why) => own.giveUp(why) };
  try {
    const secrets = [];
    const inside = { ...wish, kind: "fill", methods: begun.methods, privately: true, secrets, seen: { page: "", looks: 0 }, over: () => Boolean(own.lost), givenUp: () => own.giveUp(WINDOW_CLOSED) };
    /** What the window shows: "form", a notice before it (as readAsk has it), or null. */
    const showing = async () => {
      await settled(own.tabId);
      if (wish.fields) {
        pointedOut.set(own.tabId, wish.fields);
        // The same names on the same page. Where they do not fit here, the page is read by the rules, as without them.
        if (!(await namesTrouble(own.tabId, site.origin, wish.fields))) return "form";
        pointedOut.delete(own.tabId);
      }
      // The tab got as far as a form from here, so a page with a yes or no on it stands before that form.
      // A form may still be on its way behind a page's first buttons, so without a sign of one that waits.
      const since = Date.now();
      return watch(own.tabId, site.origin, DRAW_MS, async (documents) => {
        if (documents.some((d) => (d.password ? d.canSend : d.name))) return "form";
        const found = await noticeOn(own.tabId, site.origin, documents, Date.now() - since < DRAW_MS * 0.7);
        return found && { ...found, sure: documents.some((d) => d.behind) };
      });
    };
    const openInstead = async (url) => {
      const step = await callHost({ type: "agent_window", request: wish.id, url, instead: true }).catch(() => null);
      if (step?.status !== "ok") return false;
      await chrome.tabs.update(own.tabId, { url });
      await pause(500); // until Chrome has begun with it
      return true;
    };
    let shows = await showing();
    if (shows !== "form" && !shows?.sure && !own.lost && begun.url === now.url) {
      // A new visitor gets an error at that address: some sites set a cookie on the page before, and want to see it.
      const from = await cameFrom(tab.id, site.origin);
      if (from && from !== begun.url && (await openInstead(from))) {
        const there = await showing();
        // No better: back to what the first one asked.
        shows = there || !shows || own.lost || !(await openInstead(begun.url)) ? there : await showing();
      }
    }
    let notices = 0;
    while (shows?.ask && !own.lost) {
      const step = notices < MOST_NOTICES && (await callHost({ type: "agent_step", request: wish.id, url: `${site.origin}/`, ask: shows.ask, notice: true }).catch(() => null));
      if (step?.status !== "ok") return await failed(`the site wants a notice answered before it shows its sign-in form, and that could not be put to the user${step?.detail ? `: ${step.detail}` : ""}`);
      notices += 1;
      let how = null;
      await askAndFill({ ...inside, fields: undefined, methods: step.methods, found: shows, notice: true }, await chrome.tabs.get(own.tabId), site, async (status) => (how ??= status));
      if (!how && !own.lost) return true; // denied, or no answer: the broker has told the agent
      if (own.lost || how !== "answered") return await failed("the user answered the notice that the site shows before its sign-in form, but the page did not go on from it");
      shows = await showing();
    }
    if (own.lost || shows !== "form") return await failed(notices ? "the site showed no sign-in form after the user answered its notice. They may have declined it" : "the site showed no sign-in form that can be filled, so the phone was not asked");
    if (notices && (await callHost({ type: "agent_step", request: wish.id, url: `${site.origin}/`, notice: true }).catch(() => null))?.status !== "ok") return await failed("the request ended after the notice was answered");
    let end = null;
    const formAt = pathOf((await chrome.tabs.get(own.tabId)).url);
    const formIn = await topDocument(own.tabId);
    await askAndFill(inside, await chrome.tabs.get(own.tabId), site, async (status, detail) => (end ??= { status, detail }));
    if (!end && !own.lost) return true; // denied, or no answer: the broker has told the agent
    // Turned down or not, the page says best what it wants now: the login again, another code, or nothing it can name.
    if (own.lost || !["filled", "not_accepted"].includes(end.status)) {
      return await failed(PRIVATE_ENDS[end.status] ?? (/changed while the owner/.test(end.detail) ? "the page changed while the user was asked, so nothing was filled" : "the sign-in did not finish"));
    }
    const v = await judge(own.tabId, site.origin, begun.site, false, /not answered yet/.test(end.detail) ? RESULT_MS : SLOW_MS, null, inside.seen); // it has been waited for already
    if (own.lost || !v.at) return await failed("the site went on to another address, and whether it was signed in there is not known");
    if (v.silent) return await failed("the login was sent, but the site did not answer in time. The login may be right. Wait a few minutes before asking again, and tell the user");
    if (v.asking) return await failed(PRIVATE_ENDS.not_accepted);
    if (v.second) return await failed(`the site took the login and then wanted ${v.wants || "something more"}, which could not be finished from the phone. Tell the user`);
    if (v.broken) return await failed("the site showed an error page after the login was sent. Do not try again by yourself: tell the user, and ask");
    const landed = (await chrome.tabs.get(own.tabId)).url;
    // This page has been watched for its five seconds, in this same Chrome. The tab gets a shorter look at it if it opens
    // as the same page: not where that is still the address of the form, which may show something else to whoever just
    // comes, nor where the form's own document goes on, whose first calls were those of the form. And not where its calls
    // say nothing: there are none, or one address is called again and again.
    const begins = v.signedIn && pathOf(landed) !== formAt && (await topDocument(own.tabId)) !== formIn ? await firstCalls(own.tabId, FIRST_CALLS_MS) : null;
    const calls = begins?.length && new Set(begins).size === begins.length ? begins : null;
    const [first] = await framesOf(own.tabId, v.at);
    const [{ result: storage }] = await inPage({ target: { tabId: own.tabId, documentIds: [first] }, func: readStorage, args: [v.at] });
    // Its page must not run on beside the copy: a site that renews its session would end one of the two.
    await chrome.tabs.update(own.tabId, { url: "about:blank" });
    const cookies = await own.cookies(isOurs);
    // The agent can read all that is brought over. Some sites keep the password itself there.
    if (carries([landed, ...storage.flat(), ...cookies.map((c) => c.value)], secrets)) {
      return await failed("the sign-in worked, but this site keeps the password itself in what would be brought to the tab, where the agent could read it, so it was thrown away. Tell the user");
    }
    // Taken back meanwhile (by the agent, or with the page it was asked from)? Then the tab stays as it is.
    const open = await tellHost({ type: "agent_open", request: wish.id }).catch(() => null);
    if (own.lost || open?.open !== true) return await failed("the sign-in worked, but the request was taken back meanwhile, so it was thrown away");
    await shutIt();
    if (!(await stillOn(tab.id, site.origin))) return await say("failed", "It worked in the private window, but the tab moved to another site meanwhile, so the session was thrown away. Nothing is signed in.");
    const set = await bringOver(cookies, [site.origin, v.at]);
    if (storage.length) {
      if (v.at !== site.origin) {
        await goTo(tab.id, v.at, landed);
        await settled(tab.id);
      }
      const [document] = await framesOf(tab.id, v.at).catch(() => []);
      if (document) await inPage({ target: { tabId: tab.id, documentIds: [document] }, func: putStorage, args: [v.at, storage] });
    }
    // Chrome shows and sets those without the "Secure" mark only where http:// was granted as well (options.js).
    const { hostname } = new URL(v.at);
    const unseen = v.at.startsWith("https:") && !(await chrome.permissions.contains({ origins: [`http://${begun.site ? `*.${begun.site}` : hostname}/*`] })) ? ` ${UNSEEN_COOKIES}` : "";
    if (!set && !storage.length) return await say("failed", `The sign-in in the private window left no session to bring over. Nothing is signed in.${unseen}`);
    await goTo(tab.id, v.at, landed);
    const how = await tookIt(tab.id, site.origin, begun.site, { signed_in_after_calls: calls, landed });
    return await say(
      how.asking ? "not_accepted" : how.status,
      how.asking
        ? `The sign-in worked in agent-auth's private window, but the site did not accept that session in the tab. The private window is closed. Tell the user.${unseen}`
        : how.said.replace("No password was put into the page.", "The password went into a private window that is closed again, not into the page."),
      how.good,
    );
  } catch (e) {
    return await failed(`the sign-in did not finish: ${wentWrong(e)}`);
  } finally {
    inPrivate = null;
    pointedOut.delete(own.tabId);
    await shutIt();
  }
}

/** Put cookies from the private window into this browser's ordinary ones. Returns how many it took. */
async function bringOver(cookies, origins) {
  const theirs = cookies.map(cookieToCopy);
  for (const origin of new Set(origins)) await dropShadows(theirs, origin);
  let set = 0;
  for (const details of theirs) {
    try {
      if (await chrome.cookies.set(details)) set += 1;
    } catch {
      // one that Chrome will not take, or for an address this extension may not touch, does not stop the rest
    }
  }
  return set;
}

/**
 * The tab where this site shows its sign-in form at another of its addresses than the one the agent named, as many do;
 * the broker has then agreed to go on there, and the phone will show both addresses. Else null, and nothing was changed.
 */
async function formAtNeighbour(wish) {
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  const tabs = (await chrome.tabs.query({}).catch(() => [])).filter((t) => t.id !== undefined && !t.incognito && !t.discarded);
  const forms = [];
  for (const tab of tabs) {
    const site = await originOf(tab.id);
    if (!site || site.origin === wish.origin || !isOf(wish.site, new URL(site.origin).hostname) || !(await mayTouch(site.origin))) continue;
    const documents = await look(tab.id, site.origin);
    if (documents.some((d) => d.signIn) || (await noticeOn(tab.id, site.origin, documents))) forms.push({ tab, site });
  }
  // Two addresses with a form: not guessed at, unless one is the tab in front.
  const one = new Set(forms.map((f) => f.site.origin)).size === 1 ? forms.find((f) => f.tab.id === front?.id) ?? forms[0] : forms.find((f) => f.tab.id === front?.id);
  if (!one) return null;
  const now = await chrome.tabs.get(one.tab.id).catch(() => null); // the pages were looked at one after the other: this one may have moved on
  if (!now?.url || new URL(now.url).origin !== one.site.origin) return null;
  const answer = await callHost({ type: "agent_form_at", request: wish.id, url: now.url }).catch(() => null);
  return answer?.status === "ok" ? one : null;
}

async function agentSession(wish) {
  const done = (status, detail) => tellHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  const u = new URL(wish.origin);
  const granted = await chrome.permissions.contains({ permissions: ["cookies"], origins: [`${u.protocol}//${u.hostname}/*`] });
  if (!granted) {
    return done("not_allowed", NOT_ALLOWED);
  }
  const found = (await tabFor(wish.origin, wish.url)) ?? (await formAtNeighbour(wish));
  if (!found) return done("wrong_tab", wish.site ? NO_TAB_HERE : NO_TAB);
  if (found.pages) return done("wrong_tab", severalPages(found.pages));
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  let named = null;
  if (wish.fields) {
    // Checked on the page the agent looked at. agent-auth's own browser opens the same one, and takes them if they fit there.
    pointedOut.set(tabId, wish.fields);
    try {
      const trouble = await namesTrouble(tabId, site.origin, wish.fields);
      if (trouble) return done("nothing_filled", trouble);
      named = await namedOn(tabId, site.origin);
    } finally {
      pointedOut.delete(tabId);
    }
  }
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, session: true, closed: () => takenBack(wish, CLOSED) };
  job = mine;
  badge(tabId, ask.code);
  let applied = false;
  try {
    const answer = await callHost({
      type: "session",
      url: site.url,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
      private_window: true,
      window_open: await isAllowed(),
      ...(named ? { fields: { parts: named.parts, differs: named.differs } } : {}),
    });
    if (answer.status === "turned_away") {
      // The request is still open: the broker's own browser cannot do it, but this Chrome may.
      if (await signInPrivately(wish, tab, site, done, answer.detail)) return;
      if ((await standingOf(tabId, await look(tabId, site.origin))).some((s) => s.signedIn)) {
        const said = "That tab looks signed in already, so nothing was done and the phone was not asked. Look at the page. If it is the wrong account, sign out there first.";
        Object.assign(mine, { status: "done", detail: `The agent asked to sign this browser in. ${said}` });
        await done("unconfirmed", said);
        return;
      }
      const documents = await look(tabId, site.origin);
      const formless = !documents.some((d) => d.signIn) && !(await noticeOn(tabId, site.origin, documents));
      const other = formless && !wish.fields ? await formAtNeighbour(wish) : null;
      if (other && (await signInPrivately(wish, other.tab, other.site, done, `The site has its sign-in form on ${other.site.origin}. The phone was not asked.`))) return;
      const said = `${answer.detail}${formless ? NO_FORM_EITHER : ""}`;
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("failed", said);
      return;
    }
    if (answer.status !== "approved") {
      // The broker has already told the agent; this is for the menu. Unless
      // the broker never heard the question (the native host could not reach
      // it): then nobody has, and the agent would wait out its whole timeout.
      if (answer.status === "error") await done("failed", `agent-auth could not be asked: ${answer.detail ?? "the daemon did not answer"}. The phone was not asked.`);
      // Nor when it would not take the request from this tab. Nothing changes if it had told the agent already.
      if (answer.status === "refused" || answer.status === "off") await done("failed", String(answer.detail ?? "The request was refused."));
      Object.assign(mine, { status: "failed", detail: answer.status === "denied" ? "The agent asked to sign this browser in. Denied on your phone." : (answer.detail ?? "The agent's request was refused.") });
      return;
    }
    const opened = await openSession(answer, { origin: site.origin, nonce: ask.nonce, code: ask.code }, keys, Math.floor(Date.now() / 1000));
    if ((await originOf(tabId))?.origin !== site.origin) throw new Error("the tab moved to another site meanwhile");
    let set = 0;
    applied = true;
    const theirs = opened.cookies.map((c) => cookieToSet(c, site.origin)).filter(Boolean);
    await dropShadows(theirs, site.origin);
    for (const details of theirs) {
      try {
        if (await chrome.cookies.set(details)) set += 1;
      } catch {
        // one cookie Chrome will not take (a public suffix, a prefix rule) does not stop the rest
      }
    }
    if (opened.storage.length) {
      const documentIds = await framesOf(tabId, site.origin);
      const put = await inPage({ target: { tabId, documentIds: documentIds.slice(0, 1) }, func: putStorage, args: [site.origin, opened.storage] });
      set += put[0]?.result ?? 0;
    }
    if (set === 0) throw new Error("Chrome accepted none of the session's cookies");
    await goTo(tabId, site.origin, opened.landed);
    const how = await tookIt(tabId, site.origin, answer.site, answer);
    if (how.asking && (await signInPrivately(wish, tab, site, done, "The site did not accept the session that agent-auth made in its own browser: some sites tie a session to the browser that made it. Use fill_in_my_browser instead.", "not_accepted"))) return;
    Object.assign(mine, { status: how.good ? "done" : "failed", detail: `The agent asked to sign this browser in. ${how.said}` });
    await done(how.status, how.said);
  } catch (e) {
    const why = e instanceof AnswerError ? `the answer did not check out (${e.message})` : String(e?.message ?? e);
    Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${applied ? "The session was set, but" : "Nothing was changed:"} ${why}.` });
    await done("failed", `${applied ? "The session was set, but" : "Nothing was changed:"} ${why}.`);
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
const HOOK = "passkey-hook";

/**
 * Load the page again with the hook running before any of the page's own
 * script. The script is registered for the site only for as long as that
 * takes, and acts only in this tab (armPasskey's mark). Returns the new
 * page's documents.
 */
async function reloadHooked(tabId, origin) {
  const u = new URL(origin);
  const tab = await chrome.tabs.get(tabId);
  await chrome.scripting.unregisterContentScripts({ ids: [HOOK] }).catch(() => {});
  await chrome.scripting.registerContentScripts([
    { id: HOOK, matches: [`${u.protocol}//${u.hostname}/*`], js: ["passkey_hook.js"], runAt: "document_start", world: "MAIN", allFrames: true, persistAcrossSessions: false },
  ]);
  try {
    await inPage({ target: { tabId }, func: armPasskey, args: [origin, true] });
    // Going to the address again, not reloading: a reload of a page that came
    // from a form would ask whether to send the form again. (An address with a
    // fragment would only scroll, so that one is reloaded.)
    if (tab.url.includes("#")) await chrome.tabs.reload(tabId);
    else await chrome.tabs.update(tabId, { url: tab.url });
    await settled(tabId);
  } finally {
    await chrome.scripting.unregisterContentScripts({ ids: [HOOK] }).catch(() => {});
    await inPage({ target: { tabId }, func: disarmPasskey }).catch(() => {});
  }
  return framesOf(tabId, origin);
}

async function agentPasskey(wish) {
  const done = (status, detail) => tellHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) {
    return done("not_allowed", NOT_ALLOWED);
  }
  const found = await tabFor(wish.origin, wish.url);
  if (!found) return done("wrong_tab", NO_TAB);
  if (found.pages) return done("wrong_tab", severalPages(found.pages));
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  let documentIds = [];
  // Answer the page's waiting request. True only if a document that asked took the answer.
  const settle = async (answer) => {
    if (!documentIds.length) return false;
    try {
      const results = await inPage({ target: { tabId, documentIds }, world: "MAIN", func: settlePasskey, args: [answer] });
      return results.some((r) => r.result === true);
    } catch {
      return false; // the document that asked is gone
    }
  };
  const mine = { tabId, origin: site.origin, account: wish.account, code: "", status: "waiting", detail: "", at: Date.now(), agent: true, closed: () => takenBack(wish, CLOSED) };
  job = mine;
  try {
    documentIds = await framesOf(tabId, site.origin);
    if (documentIds.length === 0) throw new Error("the page has nothing of that site's to work with");
    await inPage({ target: { tabId, documentIds }, world: "MAIN", func: armPasskey, args: [site.origin, false] });
    await inPage({ target: { tabId, documentIds }, world: "MAIN", files: ["passkey_hook.js"] });
    const pending = async () => {
      try {
        const found = await inPage({ target: { tabId, documentIds }, world: "MAIN", func: takePasskeyAsk });
        return found.map((f) => f.result).find(Boolean) ?? null;
      } catch {
        return null; // between pages
      }
    };
    const press = async () => {
      const recipe = typeof wish.button === "string" ? wish.button.slice(0, 80) : "";
      try {
        const pressed = await inPage({ target: { tabId, documentIds }, func: pressPasskeyButton, args: [site.origin, recipe] });
        return pressed.some((p) => p.result);
      } catch {
        return false;
      }
    };
    const wait = async (ms) => {
      const until = Date.now() + ms;
      for (;;) {
        const got = await pending();
        if (got || Date.now() >= until) return got;
        await pause(250);
      }
    };
    // In order: the page asks by itself; its passkey button is pressed; the
    // page is loaded again with the hook in place from its first moment, for
    // one that asked while loading, before anything here was listening.
    let ask = await wait(300);
    let pressed = false;
    if (!ask && (pressed = await press())) ask = await wait(ASK_WAIT_MS);
    if (!ask && !pressed) {
      documentIds = await reloadHooked(tabId, site.origin);
      ask = await wait(3_000);
      if (!ask && (pressed = await press())) ask = await wait(ASK_WAIT_MS);
      if (!ask && !pressed) throw new Error("found no “sign in with a passkey” button on the page, and the page did not ask for a passkey by itself when loaded again");
    }
    if (!ask) throw new Error("the page did not ask for a passkey (some pages want the account name typed first)");
    badge(tabId, "key");
    const answer = await callHost({
      type: "passkey",
      url: site.url,
      page: pathOf((await chrome.tabs.get(tabId)).url),
      agent_request: wish.id,
      challenge: ask.challenge,
      rp_id: ask.rpId,
      allow: ask.allow,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    if (answer.status !== "approved") {
      if (answer.status === "error") await done("failed", `agent-auth could not be asked: ${answer.detail ?? "the daemon did not answer"}. The phone was not asked.`);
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

// -- agent-auth's own page, for an agent that has only this browser ---------------------
//
// ask.js draws the buttons there; this decides what they may do. A press is
// put to the broker, which leaves the request for this same Chrome like one
// from the agent's tools, and `listen` below carries it out. So everything
// above holds for it too: the site must be open in a tab and allowed, and the
// phone decides. Hand-over and passkeys only; the broker enforces that.

/** Whether this port comes from agent-auth's page itself: the broker says where that is, Chrome says where the port is from. */
async function isAskPage(sender) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab || sender.tab.incognito) return false;
  const { page } = await callHost({ type: "hello" });
  return typeof page === "string" && sender.url === page;
}

/** The sites open in this Chrome that can be signed in to from the page, as the broker sees them. */
async function askable() {
  const cookies = await chrome.permissions.contains({ permissions: ["cookies"] });
  const urls = new Set();
  for (const tab of await chrome.tabs.query({})) {
    const site = tab.id === undefined || tab.incognito ? null : await originOf(tab.id);
    if (site && (await mayTouch(site.origin))) urls.add(site.url);
  }
  if (urls.size === 0) return [];
  const answer = await callHost({ type: "page_sites", urls: [...urls] });
  if (answer.status !== "ok") throw new Error(answer.detail ?? "The broker refused.");
  return answer.sites
    .map(({ origin, accounts }) => ({
      origin,
      accounts: accounts.map((a) => ({ ...a, how: a.how.filter((h) => h !== "session" || cookies) })).filter((a) => a.how.length > 0),
    }))
    .filter((s) => s.accounts.length > 0);
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "ask-page") return port.disconnect();
  let stop = null; // takes back the request this page made
  let gone = false;
  const tell = (message) => {
    if (!gone) port.postMessage(message);
  };
  port.onDisconnect.addListener(() => {
    gone = true;
    stop?.();
  });

  async function ask({ origin, account, how, reason, page, fields }) {
    const found = await tabFor(String(origin), page ? String(origin) + String(page) : "");
    if (!found) return { status: "wrong_tab", detail: "No tab is open on that site any more. Open it, then look again." };
    if (found.pages) return { status: "choose", pages: found.pages };
    const { name } = await ensureKeys();
    let shown = null;
    const others = job?.status === "waiting" ? job : null; // somebody else's request: this one is about to be refused
    const show = () => {
      if (others && job === others) return;
      const on = job?.agent && job.status === "waiting" && job.origin === origin ? job : { code: "", account };
      if (shown?.code === on.code && shown.account === on.account && shown.privately === Boolean(on.privately)) return;
      shown = { code: on.code, account: on.account, privately: Boolean(on.privately) }; // another account, once the owner picked one on the phone
      tell({ type: "asked", ...shown });
    };
    show();
    const showing = setInterval(show, 300);
    try {
      return await callHost(
        { type: "page_ask", url: found.tab.url, account: String(account), how: String(how), reason: String(reason ?? ""), browser: name, fields: String(fields ?? "") },
        (end) => {
          stop = () => {
            end();
            inPrivate?.stop("The request was taken back");
          };
          if (gone) stop();
        },
      );
    } finally {
      clearInterval(showing);
      stop = null;
    }
  }

  const known = isAskPage(port.sender);
  let asking = false;
  port.onMessage.addListener(async (message) => {
    try {
      if (!(await known)) return; // some other page on this computer: it is told nothing
      if (message?.type === "look") tell({ type: "sites", sites: await askable() });
      else if (message?.type === "cancel") stop?.();
      else if (message?.type === "ask" && !asking) {
        asking = true;
        pageAsks += 1;
        try {
          const { status, detail, pages } = await ask(message);
          if (pages) tell({ type: "choose", pages });
          else tell({ type: "ended", status: String(status), detail: String(detail ?? "") });
        } finally {
          asking = false;
          pageAsks -= 1;
        }
      }
    } catch (e) {
      tell({ type: "problem", detail: String(e?.message ?? e) });
    }
  });
});

/**
 * agent-auth was updated and its extension's files with it: start on the new ones.
 *
 * Chrome reads an unpacked extension's files when it is loaded and not again.
 * The files' version (written into the manifest by the updater) differs from
 * the running one's only after an update. Not in the middle of a sign-in, and
 * once per version: a Chrome that loaded the extension from some other folder
 * would come back just as it was, and must not go round for ever.
 */
async function reloadAfterUpdate(onDisk) {
  if (!needsReload(VERSION, onDisk) || busy()) return false;
  try {
    if ((await reloadedFor()) === onDisk) return false;
    await setReloadedFor(onDisk);
    if (busy()) {
      await setReloadedFor(""); // a sign-in began just now: this version is still to come
      return false;
    }
  } catch {
    return false; // could not be remembered: without that it might go round
  }
  chrome.runtime.reload();
  return true;
}

/**
 * Keep one port open and ask it, over and over, whether the agent wants
 * anything. Also where you have allowed no site yet: nothing can be done
 * then, but the agent is told that, and what to tell you, at once.
 */
async function listen() {
  if (agentPort) return;
  let port;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch {
    return; // not installed yet; the alarm tries again
  }
  agentPort = port;
  const askNext = async () => {
    // Its name, so that a request meant for another linked Chrome does not come here.
    const name = await ensureKeys().then((keys) => keys.name, () => "");
    if (agentPort !== port) return;
    idlePort = null; // from here on it waits for the next request
    try {
      port.postMessage({ type: "agent_next", name, version: VERSION });
    } catch {
      if (agentPort === port) agentPort = null;
    }
  };
  port.onMessage.addListener(async (answer) => {
    const waiting = asked.get(answer?.id);
    if (waiting) {
      asked.delete(answer.id);
      return void waiting.resolve(answer);
    }
    if (agentPort !== port) return;
    if (answer?.status !== "ok") return void setTimeout(askNext, RETRY_MS); // broker not running; do not spin
    if (answer.wish) {
      try {
        await tidied;
        const wish = answer.wish;
        idlePort = port;
        if (!validWish(wish)) await tellHost({ type: "agent_done", request: String(wish.id), status: "failed", detail: "This version of the extension does not know that kind of request. The user must reload it on chrome://extensions." });
        else await ({ session: agentSession, passkey: agentPasskey }[wish.kind] ?? agentFill)(wish);
      } catch (e) {
        // One bad request must not end the listening. Nor may it stay open: the agent would wait for its whole time, and
        // every other request be refused meanwhile. Where it has ended already, the broker leaves it at that.
        const detail = `The request could not be carried out: ${wentWrong(e).slice(0, 200)}. Look at the page, then ask again.`;
        await tellHost({ type: "agent_done", request: String(answer.wish.id), status: "failed", detail }).catch(() => {});
      }
    } else if (await reloadAfterUpdate(answer.extension)) return;
    askNext();
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    if (agentPort === port) {
      agentPort = idlePort = null;
      for (const { reject } of asked.values()) reject(new Error("The agent-auth broker did not answer."));
      asked.clear();
    }
  });
  askNext();
}

// The open port keeps this worker running. Should Chrome stop it anyway, or
// the broker restart, the alarm starts the listening again within a minute.
chrome.alarms.create("agent-listen", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "agent-listen") listen();
});
// Before anything else is done for the agent: a private window that this script did not live to close.
const tidied = closeLeftOver().catch(() => {});
chrome.runtime.onStartup.addListener(listen);
chrome.runtime.onInstalled.addListener(() => {
  listen();
  // Not before the host answers: only it knows whether this is a guarded Chrome. Then the menu still offers it.
  callHost({ type: "hello" }).then((host) => host.status === "ok" && setUpSwitch(host.guarded === true)).catch(() => {});
});
listen();

/** What is left of setting up, for the menu. A guarded Chrome has no use for the private window. */
async function setUpLeft() {
  const allowed = await isAllowed();
  return { incognito: !allowed && (await callHost({ type: "hello" })).guarded !== true };
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  // Only this extension's own pages. ask.js, on agent-auth's page, has a port of its own (above) and nothing here.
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
              : message?.type === "setup"
                ? setUpLeft()
              : Promise.resolve({ error: "unknown message" });
  work.then(respond, (e) => respond({ error: String(e?.message ?? e) }));
  return true; // the answer comes later
});
