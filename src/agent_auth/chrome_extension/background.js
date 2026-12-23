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

import { ensureKeys } from "./keys.js";
import { AnswerError, b64uEncode, carries, cookieToCopy, cookieToSet, newAsk, openAnswer, openSession, totpCode, waitForNextCode } from "./lib.js";
import { armPasskey, disarmPasskey, frameOrigin, onPage, pressPasskeyButton, putStorage, readStorage, settlePasskey, takePasskeyAsk } from "./page.js";
import { HOW_TO_ALLOW, PrivateWindow, WINDOW_CLOSED, closeLeftOver, isAllowed } from "./private_window.js";
import { standing } from "./standing.js";

const HOST = "com.agentauth.fill";
const HOLD_MS = 60_000;
const SELF = new URL(chrome.runtime.getURL("/")).origin;

/** A sign-in in the private window that is under way: { tabId: the ordinary tab it is for, stop(why) }. */
let inPrivate = null;
/** The fill in flight or just finished: { tabId, origin, account, code, status, detail, at }. One at a time. */
let job = null;
/** Approved values that had no field yet: { tabId, origin, password?, codes?, otp?, until }. */
let held = null;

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
async function inPage(injection) {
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
const NO_TAB = "No tab in Chrome is open on that site, so the phone was not asked. Open the site in a tab first.";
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
const DRAW_MS = 5_000; // how long a page gets to draw its sign-in form before "there is none" is believed
const STEP_MS = 20_000; // how long an approved value waits for the step of the sign-in that asks for it
const TEXT_MS = 30_000; // how long choosing "text me a code" on a page may take in all,
const TEXT_IDLE_MS = 8_000; // and since the last thing that could be pressed
const PRESSED_MS = 1_000;
const RESULT_MS = 12_000; // how long a site gets to take a login before the agent is told it did not,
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
  while (Date.now() < until && Date.now() - changed < TEXT_IDLE_MS) {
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
 * [status, words for the agent, the address that now asks for a code if one does].
 */
async function howItWent(tabId, origin, sentPassword) {
  const most = Date.now() + SLOW_MS;
  let until = Date.now() + RESULT_MS;
  let calm = 0;
  let last = [];
  let from; // the document the login was sent from
  let waiting = false;
  while (Date.now() < until) {
    await pause(300);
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
      calm = 0;
      continue;
    }
    const blocked = last.find((d) => d.sent?.how === "blocked")?.sent;
    if (blocked) {
      return ["not_accepted", {
        incomplete: "But the page's own check stopped it: something else on the form is missing or wrong (a box to tick, a field to fill). Nothing was sent, and the password was taken out again. Look at the page, complete it, then ask again.",
        asleep: "But the page kept its sign-in button switched off, so nothing was sent, and the password was taken out again. It may want something first, such as a captcha. Look at the page and tell the user.",
        address: "But that form would have put the password into the page's address, so it was stopped and taken out again. Tell the user.",
      }[blocked.why]];
    }
    const code = sentPassword && last.some((d) => d.code) && !last.some((d) => d.password);
    const asking = !code && (last.some((d) => d.signIn) || (!sentPassword && last.some((d) => d.code)));
    calm = asking ? 0 : calm + 1;
    if (code && calm >= 2) {
      return ["filled", "The page now asks for a code: for an authenticator code, ask again with fill=code; for one sent to the user, fill=phone_code.", origin];
    }
    if (sentPassword && calm >= 3 && last.some((d) => d.texts)) return ["filled", WAYS_SAID, origin, true];
    // Not the page's own words or title: a page that kept the password could pass it to the agent that way.
    if (calm >= 3 && last.some((d) => d.broken)) {
      return ["not_accepted", "But the site then showed an error page, so it is most likely not signed in. The login itself may be right. Do not send it again by yourself: look at the page, tell the user, and ask whether to try once more."];
    }
    if (calm >= 3) return ["filled", "The page no longer asks for it. That alone does not show that it is signed in: look at the page. " + WAITS];
  }
  if (waiting) return ["filled", "The site has not answered yet, so whether it took it is not known. Do not send it again: look at the page in a while."];
  if (last.some((d) => d.signIn || (!sentPassword && d.code))) {
    if (!sentPassword) return ["not_accepted", "The page still asks for a code: this one was mistyped or too old, or the site wants a second one. If there was a password before it, that was accepted, so do not send the login again. Look at the page. If it wants a new code sent, tell the user; then ask again with fill=phone_code (or fill=code for an authenticator code), at most twice.", last.some((d) => d.code && d.sure) ? origin : null];
    return ["not_accepted", "The page still asks for it, so the site most likely turned it down, or wants something else first (a captcha, a box to tick). Do not send it again: repeated wrong logins lock accounts. Look at the page and tell the user."];
  }
  return ["filled", "The page had not finished loading when this was written: look at it."];
}

async function agentFill(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another fill is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) return done("not_allowed", NOT_ALLOWED);
  const found = await tabFor(wish.origin, wish.url);
  if (!found) return done("wrong_tab", NO_TAB);
  if (found.pages) return done("wrong_tab", severalPages(found.pages));
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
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
    const step = offer && (await callHost({ type: "agent_step", request: wish.id, url: `${site.origin}/`, offer }).catch(() => null));
    if (step?.status !== "ok") {
      return done("text_me", `The page asks how to send the code, and that could not be answered automatically${STUCK_SAID[way.stuck] && !offer ? ` (${STUCK_SAID[way.stuck]})` : ""}. The phone was not asked. Ask the user which way they want, choose that on the page, then ask again with fill=phone_code.`);
    }
    return askAndFill({ ...wish, methods: step.methods, way: { ...way, agreed: offer } }, tab, site, done);
  }
  await askAndFill(wish, tab, site, done);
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
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, privately: wish.privately === true, closed: () => (wish.privately ? wish.givenUp() : done("failed", CLOSED)) };
  job = mine;
  badge(tabId, ask.code);
  let values = {};
  try {
    const shown = wish.privately ? await topDocument(tabId) : null; // the page the phone is about to name
    const answer = await callHost({
      type: "fill",
      url: site.url,
      page: pathOf((await chrome.tabs.get(tabId)).url),
      account: wish.account,
      methods: wish.methods,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    if (answer.status === "text_instead") {
      const way = wish.way ?? { pressed: [], sent: false, agreed: null, opening: true };
      const got = await haveItTexted(tabId, site.origin, way);
      const at = got?.at ?? site.origin;
      const step = got && (await callHost({ type: "agent_step", request: wish.id, url: `${at}/`, offer: got.offer }).catch(() => null));
      if (step?.status === "ok") {
        const now = await chrome.tabs.get(tabId);
        const next = { ...wish, origin: at, methods: step.methods, way: got.offer ? { ...way, agreed: got.offer } : undefined };
        return await askAndFill(next, now, { origin: at, url: `${at}/` }, done, got.offer ? before : `${before}The user had the site text the code. `);
      }
      Object.assign(mine, { status: "failed", detail: "The text option could not be chosen on the page. The agent was told to do it." });
      await done("text_me", `${before}The user wants the site to text them a code, and has agreed to being texted, but that could not be done automatically${STUCK_SAID[way.stuck] ? ` (${STUCK_SAID[way.stuck]})` : ""}. ${howToGoOn(way.stuck)}`);
      return;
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
      { origin: site.origin, account: wish.account, methods: wish.methods, nonce: ask.nonce, code: ask.code },
      keys,
      Math.floor(Date.now() / 1000),
    );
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
        if (idle >= 14) break;
        await pause(250);
        continue;
      }
      const [doc, what] = step;
      let result = null;
      try {
        [{ result }] = await inPage({ target: { tabId, documentIds: [doc.documentId] }, func: onPage, args: [at, "fill", what, { submit: true }] });
      } catch (e) {
        // Gone between the look and the fill: look again. Not answering: it may have been filled, so never again.
        if (/not answering/.test(String(e?.message))) throw e;
      }
      if (result?.refused) {
        refused = result.refused;
        break;
      }
      for (const kind of result?.filled ?? []) {
        filled.push(kind);
        // Each value goes into a page once. A step that comes round again was turned down.
        if (kind === "code") delete values.codes, delete values.otp;
        else delete values[kind];
      }
      if (result?.filled?.length && !result.submitted && !filled.includes("password")) break; // a code with nothing to press
      await pause(250);
    }

    let status = "filled";
    let said;
    if (filled.length === 0) {
      status = "nothing_filled";
      said = refused === "no_way_on"
        ? "Nothing was filled: the page has no form and no sign-in button any more."
        : refused === "no_name"
        ? "Nothing was filled: the page has a password field, but no field for the username was found."
        : "Approved, but there was no field for it on the page any more. Nothing was filled.";
    } else {
      said = `Filled the ${[...new Set(filled)].join(" and ")} and pressed on.`;
      if (values.password !== undefined) {
        status = "not_accepted";
        said = "Filled the username and sent it on, but no password field followed. The site may not know that username, or wants something else first: look at the page. The password was not used and is no longer held.";
      } else {
        const [ended, words, asks, ways] = await howItWent(tabId, (await here()) ?? site.origin, filled.at(-1) !== "code");
        status = ended;
        if (asks && ended === "not_accepted") {
          // Mistyped, too old, or a second one is wanted: the owner is asked again, in this same request. The broker counts.
          values = {};
          const step = await callHost({ type: "agent_step", request: wish.id, url: `${asks}/`, again: true }).catch(() => null);
          if (step?.status === "ok") {
            const now = await chrome.tabs.get(tabId);
            return await askAndFill({ ...wish, origin: asks, methods: step.methods, way: undefined }, now, { origin: asks, url: `${asks}/` }, done, `${before}${said} The page asked for a code again. `);
          }
        } else if (asks && filled.includes("password")) {
          values = {};
          // Where the page asks how to send a code, the owner is shown what it says about a text before one is sent.
          const way = ways ? { pressed: [], sent: false, agreed: null } : undefined;
          const offer = ways ? (await haveItTexted(tabId, asks, way))?.offer : undefined;
          const step = ways && !offer ? null : await callHost({ type: "agent_step", request: wish.id, url: `${asks}/`, offer }).catch(() => null);
          if (step?.status === "ok") {
            const now = await chrome.tabs.get(tabId);
            return await askAndFill({ ...wish, origin: asks, methods: step.methods, way: way && { ...way, agreed: offer } }, now, { origin: asks, url: `${asks}/` }, done, `${said} The page then asked ${ways ? "how to send a code" : "for a code"}. `);
          }
        }
        said += ` ${words}`;
      }
    }
    Object.assign(mine, { status: "done", detail: `The agent asked. ${before}${said}` });
    await done(status, before + said);
  } catch (e) {
    const why = e instanceof AnswerError ? `the answer did not check out (${e.message})` : String(e?.message ?? e);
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
async function judge(tabId, origin, site, secondStep, slow = SLOW_MS) {
  const most = Date.now() + slow;
  let until = Date.now() + RESULT_MS;
  const v = { at: null, asking: false, second: false, wants: "", broken: false, signedIn: false };
  let calm = 0;
  let second = 0;
  let sure = 0;
  let away = 0;
  while (Date.now() < until) {
    const at = await onSite(tabId, origin, site);
    if (at !== v.at) calm = second = sure = 0;
    v.at = at;
    away = at ? 0 : away + 1;
    if (away >= 12) break;
    const loading = (await chrome.tabs.get(tabId).catch(() => null))?.status === "loading";
    if (loading) until = Math.min(most, Date.now() + RESULT_MS);
    const documents = at ? await look(tabId, at) : [];
    v.broken = documents.some((d) => d.broken);
    const stands = await standingOf(tabId, documents);
    v.signedIn = stands.some((s) => s.signedIn) && !stands.some((s) => s.second || s.shut); // one frame's "Log out" does not outvote another's doubt
    sure = v.signedIn ? sure + 1 : 0;
    v.asking = documents.some((d) => d.signIn);
    v.silent = loading && (v.asking || !documents.length); // what is left of the page before says nothing
    v.wants = stands.find((s) => s.wants)?.wants ?? (documents.some((d) => d.code) ? "a code" : "");
    // Security settings read much like the question itself. On a page like that, it is only a question if the broker met one too.
    const asked = stands.some((s) => s.second && (!(s.leaves || s.full) || secondStep)) || documents.some((d) => d.code || (d.texts && !stands.some((s) => s.leaves)));
    second = !v.asking && asked ? second + 1 : 0;
    calm = !v.asking && !second && documents.some((d) => d.text > 0) ? calm + 1 : 0;
    if (second >= 5 || (sure >= 5 && !secondStep) || calm >= (v.broken ? 5 : 20)) break; // the rest may still be on its way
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
  const v = await judge(tabId, origin, site, answer.second_step);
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
  nothing_filled: "the form was gone by the time the owner answered, so nothing was filled",
  text_me: "the owner wanted the code texted, but how to ask that page for it was not found",
};

/**
 * Sign in in a window of this extension's own that the agent cannot look into (private_window.js), then bring the
 * session to the tab. For a site that turns agent-auth's own browser away. The owner is asked for this by itself.
 *
 * False if this is no such case, and nothing was done or said: no form in the person's own tab either, or the owner's
 * rules keep the password out of this browser. Never falls back to the tab the agent can read.
 */
async function signInPrivately(wish, tab, site, done, why, status = "failed") {
  const now = await chrome.tabs.get(tab.id).catch(() => null);
  if (!now || !(await watch(tab.id, site.origin, DRAW_MS, (documents) => documents.some((d) => d.signIn)))) return false;
  const allowed = await isAllowed();
  const step = await callHost({ type: "agent_window", request: wish.id, url: now.url, allowed: false }).catch(() => null);
  if (step?.status !== "ok") return false;
  const ended = async (status, said, good = false) => {
    if (job?.agent) Object.assign(job, { status: good ? "done" : "failed", detail: `The agent asked to sign this browser in. ${said}` });
    await done(status, said);
    return true;
  };
  const unasked = /phone was not asked/.test(why) ? "" : " The phone was not asked for that.";
  if (!allowed) {
    return ended(status, `${why} agent-auth could sign in there in a private (Incognito) window of its own, which the agent cannot see, but Chrome has not been told to allow that. ${HOW_TO_ALLOW}${unasked}`);
  }
  // A site shares its cookies between its addresses, and Chrome shows an extension only those of addresses it was given.
  const { protocol } = new URL(site.origin);
  if (step.site && !(await chrome.permissions.contains({ origins: [`${protocol}//*.${step.site}/*`] }))) {
    return ended(status, `${why} agent-auth could sign in there in a private window of its own, but is allowed on only a part of that site. The user adds *.${step.site} on the agent-auth extension's options page, under Let the agent ask.${unasked}`);
  }
  const begun = await callHost({ type: "agent_window", request: wish.id, url: now.url, allowed: true }).catch(() => null);
  if (begun?.status !== "ok") return ended(status, `${why} ${begun?.detail ?? "agent-auth did not answer"}.`);
  const isOurs = (host) => host === new URL(site.origin).hostname || isOf(begun.site, host);
  let own;
  try {
    own = await PrivateWindow.open(begun.url, { host: new URL(site.origin).hostname, site: begun.site });
  } catch (e) {
    return ended(status, `${why} The private window that agent-auth uses for such sites could not be used: ${String(e?.message ?? e)}.${unasked}`);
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
  own.onLost = () => done("failed", `${own.lost}. Nothing was brought to the tab.`);
  inPrivate = { tabId: tab.id, stop: (why) => own.giveUp(why) };
  try {
    await settled(own.tabId);
    const form = (documents) => documents.some((d) => (d.password ? d.canSend : d.name));
    if (!(await watch(own.tabId, site.origin, DRAW_MS, form))) return await failed("the site showed no sign-in form that can be filled, so the phone was not asked");
    let end = null;
    const secrets = [];
    const inside = { ...wish, kind: "fill", methods: begun.methods, privately: true, secrets, over: () => Boolean(own.lost), givenUp: () => own.giveUp(WINDOW_CLOSED) };
    await askAndFill(inside, await chrome.tabs.get(own.tabId), site, async (status, detail) => (end ??= { status, detail }));
    if (!end && !own.lost) return true; // denied, or no answer: the broker has told the agent
    // Turned down or not, the page says best what it wants now: the login again, another code, or nothing it can name.
    if (own.lost || !["filled", "not_accepted"].includes(end.status)) {
      return await failed(PRIVATE_ENDS[end.status] ?? (/changed while the owner/.test(end.detail) ? "the page changed while the owner was asked, so nothing was filled" : "the sign-in did not finish"));
    }
    const v = await judge(own.tabId, site.origin, begun.site, false, /not answered yet/.test(end.detail) ? RESULT_MS : SLOW_MS); // it has been waited for already
    if (own.lost || !v.at) return await failed("the site went on to another address, and whether it was signed in there is not known");
    if (v.silent) return await failed("the login was sent, but the site did not answer in time. The login may be right. Wait a few minutes before asking again, and tell the user");
    if (v.asking) return await failed(PRIVATE_ENDS.not_accepted);
    if (v.second) return await failed(`the site took the login and then wanted ${v.wants || "something more"}, which could not be finished from the phone. Tell the user`);
    if (v.broken) return await failed("the site showed an error page after the login was sent. Do not try again by yourself: tell the user, and ask");
    const landed = (await chrome.tabs.get(own.tabId)).url;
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
    const open = await callHost({ type: "agent_open", request: wish.id }).catch(() => null);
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
    if (!set && !storage.length) return await say("failed", "The sign-in in the private window left no session to bring over. Nothing is signed in.");
    await goTo(tab.id, v.at, landed);
    const how = await tookIt(tab.id, site.origin, begun.site, {});
    return await say(
      how.asking ? "not_accepted" : how.status,
      how.asking
        ? "The sign-in worked in agent-auth's private window, but the site did not accept that session in the tab. The private window is closed. Tell the user."
        : how.said.replace("No password was put into the page.", "The password went into a private window that is closed again, not into the page."),
      how.good,
    );
  } catch (e) {
    return await failed(`the sign-in did not finish: ${String(e?.message ?? e)}`);
  } finally {
    inPrivate = null;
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

async function agentSession(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  const u = new URL(wish.origin);
  const granted = await chrome.permissions.contains({ permissions: ["cookies"], origins: [`${u.protocol}//${u.hostname}/*`] });
  if (!granted) {
    return done("not_allowed", NOT_ALLOWED);
  }
  const found = await tabFor(wish.origin, wish.url);
  if (!found) return done("wrong_tab", NO_TAB);
  if (found.pages) return done("wrong_tab", severalPages(found.pages));
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, session: true, closed: () => done("failed", CLOSED) };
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
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${answer.detail}` });
      await done("failed", answer.detail);
      return;
    }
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
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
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
  const mine = { tabId, origin: site.origin, account: wish.account, code: "", status: "waiting", detail: "", at: Date.now(), agent: true, closed: () => done("failed", CLOSED) };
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

  async function ask({ origin, account, how, reason, page }) {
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
        { type: "page_ask", url: found.tab.url, account: String(account), how: String(how), reason: String(reason ?? ""), browser: name },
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
        try {
          const { status, detail, pages } = await ask(message);
          if (pages) tell({ type: "choose", pages });
          else tell({ type: "ended", status: String(status), detail: String(detail ?? "") });
        } finally {
          asking = false;
        }
      }
    } catch (e) {
      tell({ type: "problem", detail: String(e?.message ?? e) });
    }
  });
});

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
    try {
      port.postMessage({ type: "agent_next", name });
    } catch {
      if (agentPort === port) agentPort = null;
    }
  };
  port.onMessage.addListener(async (answer) => {
    if (agentPort !== port) return;
    if (answer?.status !== "ok") return void setTimeout(askNext, RETRY_MS); // broker not running; do not spin
    if (answer.wish) {
      try {
        await tidied;
        const wish = answer.wish;
        if (!validWish(wish)) await callHost({ type: "agent_done", request: String(wish.id), status: "failed", detail: "This version of the extension does not know that kind of request. The user must reload it on chrome://extensions." });
        else await ({ session: agentSession, passkey: agentPasskey }[wish.kind] ?? agentFill)(wish);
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
// Before anything else is done for the agent: a private window that this script did not live to close.
const tidied = closeLeftOver().catch(() => {});
chrome.runtime.onStartup.addListener(listen);
chrome.runtime.onInstalled.addListener(listen);
listen();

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
              : Promise.resolve({ error: "unknown message" });
  work.then(respond, (e) => respond({ error: String(e?.message ?? e) }));
  return true; // the answer comes later
});
