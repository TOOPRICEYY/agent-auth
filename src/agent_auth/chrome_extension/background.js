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

import { ensureKeys } from "./keys.js";
import { AnswerError, b64uEncode, newAsk, openAnswer, totpCode } from "./lib.js";
import { fillFrame, frameOrigin } from "./page.js";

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

async function fillTab(tabId, origin, what) {
  const now = await originOf(tabId);
  if (now?.origin !== origin) throw new Error("The tab moved to another site while you were approving. Nothing was filled.");
  // Ask every reachable frame which origin it is, and send values only to
  // the documents that match. A frame from anywhere else never receives them,
  // not even into this extension's isolated script there.
  const frames = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: frameOrigin });
  const documentIds = frames.filter((f) => f.result === origin && f.documentId).map((f) => f.documentId);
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
