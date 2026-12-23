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
import { AnswerError, b64uEncode, cookieToSet, newAsk, openAnswer, openSession, totpCode, waitForNextCode } from "./lib.js";
import { armPasskey, disarmPasskey, frameOrigin, onPage, pressMarked, pressPasskeyButton, putStorage, settlePasskey, takePasskeyAsk } from "./page.js";
import { standing } from "./standing.js";

const HOST = "com.agentauth.fill";
const HOLD_MS = 60_000;
const SELF = new URL(chrome.runtime.getURL("/")).origin;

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
const HOLD_ASK_MS = 900_000; // the longest a question may wait on the phone
const RESULT_MS = 12_000; // how long a site gets to take a login before the agent is told it did not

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
  const until = Date.now() + RESULT_MS;
  let calm = 0;
  let last = [];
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
    if (tab.status !== "complete" || !last.length) {
      calm = 0;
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

async function agentFillHere(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another fill is waiting for the phone in this browser.");
  if (!(await mayTouch(wish.origin))) return done("not_allowed", NOT_ALLOWED);
  const found = await tabFor(wish.origin);
  if (!found) return done("wrong_tab", NO_TAB);
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  if (wish.fields) pointedOut.set(tabId, wish.fields);
  if (wish.fields && !wish.step) {
    // Named by the agent: that and nothing else, so what is wrong with it is said before the phone is asked.
    const good = (d) => (d.pointed?.any && !["password", "code", "username", "button"].some((k) => d.pointed.wrong[k] && d.pointed.wrong[k] !== "none") && !(d.pointed.wrong.button && wish.fields.button) ? d : null);
    const docs = await watch(tabId, site.origin, DRAW_MS, (all) => (all.some(good) ? all : null));
    if (!docs) {
      const seen = (await look(tabId, site.origin)).map((d) => d.pointed?.wrong ?? {});
      const say = Object.keys(wish.fields).map((k) => [k, seen.map((w) => w[k]).find((w) => w && w !== "none") ?? (seen.every((w) => w[k]) ? "none" : "")]).filter(([, w]) => w);
      return done("nothing_filled", `The fields you named could not be used. ${say.map(([k, w]) => `${k}: ${WRONG[w]}`).join(". ")}. Look at the page and name them again, by selector or visible name, or leave \`fields\` out. The phone was not asked.`);
    }
    if (docs.filter(good).length > 1) return done("nothing_filled", "The fields you named are in more than one part (frame) of the page. Use narrower selectors. The phone was not asked.");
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
    const step = offer && (await callHost({ type: "agent_step", request: wish.id, url: `${site.origin}/`, offer }).catch(() => null));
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
  const step = await callHost({ type: "agent_step", request: wish.id, url: `${at}/`, ask: found.ask, ...more, ...(again ? { again } : {}) }).catch(() => null);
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
      const step = await callHost({ type: "agent_step", request: wish.id, url: `${at}/`, sent }).catch(() => null);
      if (step?.status === "ok") {
        return askAndFill({ ...wish, origin: at, methods: step.methods, way: undefined, found: undefined }, await chrome.tabs.get(tabId), { origin: at, url: `${at}/` }, done, before);
      }
    } else if (!shows.some((d) => d.password)) {
      const found = await readAsk(tabId, at);
      if (found?.likely && (await askInItsWords({ ...wish, tabId }, found, at, done, before))) return;
    }
  }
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
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true };
  job = mine;
  badge(tabId, ask.code);
  let values = {};
  let over = false;
  try {
    if (wish.found) {
      // The page may go on by itself, as when the owner approves in the site's own app: then there is nothing left to ask.
      wentOn(tabId, wish.found, HOLD_ASK_MS, () => over).then((moved) => moved && !over && callHost({ type: "agent_moved", request: wish.id }).catch(() => {}));
    }
    // What the page calls the fields that the agent pointed out: the owner sees that, and only that is filled.
    // Names are for the page they were given for; a code asked for after the login is another one.
    if (before && !wish.found && !wish.fields?.code) pointedOut.delete(tabId);
    const pointed = wish.fields && !wish.found && pointedOut.has(tabId) ? (await look(tabId, site.origin)).map((d) => d.pointed).find((x) => x?.any && x.parts.length) : null;
    const [next] = (!wish.found && nextStep(await look(tabId, site.origin), wish.methods.includes("password") ? { username: "?", password: "?" } : { otp: "?" }, false)) || [];
    const away = next?.away ?? "";
    const answer = await callHost({
      type: "fill",
      ...(away ? { sends_to: away } : {}),
      ...(pointed ? { fields: { parts: pointed.parts, differs: pointed.differs } } : {}),
      url: site.url,
      account: wish.account,
      methods: wish.methods,
      browser: { enc_public_key: b64uEncode(keys.publicPoint), nonce: ask.nonce, code: ask.code },
      agent_request: wish.id,
      tab_title: String(tab.title ?? "").slice(0, 120),
    });
    over = true;
    if (answer.status === "moved_on" || answer.status === "picked") {
      const { found } = wish;
      const label = found.ask.choices.find((c) => c.id === answer.picked)?.label ?? "";
      if (answer.status === "picked") {
        const did = await pressPick(tabId, site.origin, found, answer.picked);
        if (did === "changed") {
          // Something else shows now, perhaps because of the choice itself: terms, a price, one more box. The owner has not seen that.
          const now = await readAsk(tabId, site.origin);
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
      // A code that a site sends cannot be worked out on the phone; one from an app can.
      return await nextOnPage(wish, tabId, done, `${before}${answer.status === "picked" ? "The user chose how to go on, and that was pressed. " : ""}`, answer.status === "picked" && !/\bapp\b|authenticat/i.test(label));
    }
    if (answer.status === "text_instead") {
      const way = wish.way ?? { pressed: [], sent: false, agreed: null, opening: true };
      const got = await haveItTexted(tabId, site.origin, way);
      const at = got?.at ?? site.origin;
      const step = got && (await callHost({ type: "agent_step", request: wish.id, url: `${at}/`, offer: got.offer }).catch(() => null));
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
        const [ended, words, asks, ways] = await howItWent(tabId, (await here()) ?? site.origin, filled.at(-1) !== "code");
        status = ended;
        if (asks && ended === "not_accepted") {
          // Mistyped, too old, or a second one is wanted: the owner is asked again, in this same request. The broker counts.
          values = {};
          const step = await callHost({ type: "agent_step", request: wish.id, url: `${asks}/`, again: true }).catch(() => null);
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
          if (found?.ask.choices.length && (await askInItsWords({ ...wish, tabId, way }, found, asks, done, `${said} The page then asked how to send a code. `, offer ? { offer } : {}))) return;
          const step = ways && !offer ? null : await callHost({ type: "agent_step", request: wish.id, url: `${asks}/`, offer }).catch(() => null);
          if (step?.status === "ok") {
            const now = await chrome.tabs.get(tabId);
            return await askAndFill({ ...wish, origin: asks, methods: step.methods, way: way && { ...way, agreed: offer } }, now, { origin: asks, url: `${asks}/` }, done, `${said} The page then asked ${ways ? "how to send a code" : "for a code"}. `);
          }
        }
        if (ended === "filled" && !asks) {
          values = {};
          const at = (await originOf(tabId))?.origin;
          const found = at && (await mayTouch(at)) ? await readAsk(tabId, at) : null;
          if (found?.likely && (await askInItsWords({ ...wish, tabId }, found, at, done, `${before}${said} The page then asked for something else. `))) return;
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

async function agentSession(wish) {
  const done = (status, detail) => callHost({ type: "agent_done", request: wish.id, status, detail }).catch(() => {});
  if (job?.status === "waiting") return done("failed", "Another request is waiting for the phone in this browser.");
  const u = new URL(wish.origin);
  const granted = await chrome.permissions.contains({ permissions: ["cookies"], origins: [`${u.protocol}//${u.hostname}/*`] });
  if (!granted) {
    return done("not_allowed", NOT_ALLOWED);
  }
  const found = await tabFor(wish.origin);
  if (!found) return done("wrong_tab", NO_TAB);
  const { tab, site } = found;
  const tabId = tab.id;
  await awake(tab);
  const keys = await ensureKeys();
  const ask = newAsk();
  const mine = { tabId, origin: site.origin, account: wish.account, code: ask.code, status: "waiting", detail: "", at: Date.now(), agent: true, session: true };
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
    if (!(await stillOn(tabId, site.origin))) {
      const said = "The session was set, and the site then sent the tab on to another address, so whether it is signed in there is not known. Look at the page before asking again.";
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("failed", said);
      return;
    }
    // Did the site take it? A page that asks to sign in, be it for the name only, did not. One that asks for a code, or
    // how to send one, took the login and is not done. And a page that asks for nothing is signed in only if something
    // on it says so. Pages that draw themselves with JavaScript show nothing at first, so each has to hold for a second.
    let calm = 0;
    let second = 0;
    let broken = false;
    let signedIn = false;
    let sure = 0;
    const settledOn = await watch(tabId, site.origin, RESULT_MS, async (documents) => {
      broken = documents.some((d) => d.broken);
      const at = await standingOf(tabId, documents);
      signedIn = at.some((s) => s.signedIn) && !at.some((s) => s.second || s.shut); // one frame's "Log out" does not outvote another's doubt
      sure = signedIn ? sure + 1 : 0;
      const asks = documents.some((d) => d.signIn);
      // Security settings read much like the question itself. On a page like that, it is only a question if the broker met one too.
      const asked = at.some((s) => s.second && (!(s.leaves || s.full) || answer.second_step)) || documents.some((d) => d.code || (d.texts && !at.some((s) => s.leaves)));
      second = !asks && asked ? second + 1 : 0;
      calm = !asks && !second && documents.some((d) => d.text > 0) ? calm + 1 : 0;
      return second >= 5 || (sure >= 5 && !answer.second_step) || calm >= (broken ? 5 : 20); // the rest may still be on its way
    });
    const stillAsking = !settledOn && !calm && !second;
    if (stillAsking) {
      const said = "The site did not accept the handed-over session: the page still asks to sign in. Some sites tie a session to the browser that made it. Use fill_in_my_browser instead.";
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("not_accepted", said);
    } else if (second || (answer.second_step && !broken && !signedIn)) {
      const said = "Not signed in yet: the site took the login and now asks for a second step, such as a code it sends to the user. Tell the user. Do not choose how the code is sent, and do not enter one.";
      Object.assign(mine, { status: "failed", detail: "The agent asked to sign this browser in. The site took the login and now asks for a second step." });
      await done("second_step_needed", `${said} Once the user has chosen how to get the code, fill_in_my_browser with fill=phone_code asks their phone for it.`);
    } else if (broken) {
      const said = "The session was set, but the site then showed an error page, so whether it is signed in is not known. Look at the page and tell the user before asking again.";
      Object.assign(mine, { status: "failed", detail: `The agent asked to sign this browser in. ${said}` });
      await done("failed", said);
    } else if (!signedIn || answer.second_step) {
      const said = answer.second_step
        ? "The site took the login and then wanted a second step. The page now looks signed in, but that step was not seen to finish. Look at the page before going on."
        : "The site took the session and no longer asks for a login, but the page does not clearly show that it is signed in. It may want something more. Look at the page before going on.";
      Object.assign(mine, { status: "done", detail: `The agent asked to sign this browser in. ${said}` });
      await done("unconfirmed", said);
    } else {
      Object.assign(mine, { status: "done", detail: "The agent asked, you approved, and this browser was signed in. No password was put into the page." });
      await done("signed_in", "Chrome is signed in on that site, and the tab has moved on. No password was put into the page. Should the page still ask for something, the sign-in is not finished: tell the user what it asks.");
    }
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
  const found = await tabFor(wish.origin);
  if (!found) return done("wrong_tab", NO_TAB);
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
  const mine = { tabId, origin: site.origin, account: wish.account, code: "", status: "waiting", detail: "", at: Date.now(), agent: true };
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
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab) return false;
  const { page } = await callHost({ type: "hello" });
  return typeof page === "string" && sender.url === page;
}

/** The sites open in this Chrome that can be signed in to from the page, as the broker sees them. */
async function askable() {
  const cookies = await chrome.permissions.contains({ permissions: ["cookies"] });
  const urls = new Set();
  for (const tab of await chrome.tabs.query({})) {
    const site = tab.id === undefined ? null : await originOf(tab.id);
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

  async function ask({ origin, account, how, reason }) {
    const found = await tabFor(String(origin));
    if (!found) return { status: "wrong_tab", detail: "No tab is open on that site any more. Open it, then look again." };
    const { name } = await ensureKeys();
    let shown = null;
    const show = () => {
      const on = job?.agent && job.status === "waiting" && job.origin === origin ? job : { code: "", account };
      if (shown?.code === on.code && shown.account === on.account) return;
      shown = { code: on.code, account: on.account }; // another account, once the owner picked one on the phone
      tell({ type: "asked", ...shown });
    };
    show();
    const showing = setInterval(show, 300);
    try {
      return await callHost(
        { type: "page_ask", url: found.tab.url, account: String(account), how: String(how), reason: String(reason ?? ""), browser: name },
        (end) => {
          stop = end;
          if (gone) end();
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
          const { status, detail } = await ask(message);
          tell({ type: "ended", status: String(status), detail: String(detail ?? "") });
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
