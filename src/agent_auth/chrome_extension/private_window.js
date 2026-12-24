// A window of this extension's own that nothing else in this Chrome can look
// into: an Incognito window. For sites that turn agent-auth's own browser away
// and so can only be signed in to from here.
//
// An extension sees Incognito windows only where the user has said so for that
// one extension ("Allow in Incognito", chrome://extensions). So with the
// setting on for this extension and off for the one an agent drives this
// browser with, a password typed here is out of the agent's reach: it cannot
// list the tab, read it, take a picture of it or see its requests. What it can
// still see is a picture of the whole screen, if it can take one.
//
// Every Incognito window shares one set of cookies with every other. Hence:
//
//   * It is not opened while another Incognito window is, and it is given up
//     as soon as another one opens.
//   * Before it is closed, what was signed in is removed: all cookies of that
//     set, or beside somebody else's window those from before it opened and the
//     site's. (Never through chrome.browsingData: called from here, that empties
//     the ordinary profile.) Also what the site's page keeps by itself.
//   * A note of it is kept until it is closed, so that one left behind by this
//     script being stopped is closed when it runs again.

import { forgetWindow, noteSwitchShown, noteWindow, notedWindow, wasSwitchShown } from "./keys.js";

export const isAllowed = () => chrome.extension.isAllowedIncognitoAccess();

/** Chrome's page about this extension, which has the switch. Chrome lets nobody but the user turn it. */
export const showSwitch = () => chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` });

/**
 * Part of setting up: where the switch is off, take the user to it, once in this Chrome. `guarded` is a Chrome in
 * which the private window is never used, because its agent can look into every window.
 */
export async function setUpSwitch(guarded) {
  if (guarded || (await isAllowed()) || (await wasSwitchShown())) return;
  await noteSwitchShown();
  await showSwitch();
}

export const WINDOW_CLOSED = "The private window was closed before the sign-in was finished";

const privateTabs = async () => (await chrome.tabs.query({})).filter((tab) => tab.incognito);

/** The cookie jar all Incognito windows share, or null once the last of them is closed. */
async function jar() {
  if (!chrome.cookies) return null; // the owner took that permission back
  const theirs = new Set((await privateTabs()).map((tab) => tab.id));
  return (await chrome.cookies.getAllCookieStores()).find((store) => store.tabIds.some((id) => theirs.has(id)))?.id ?? null;
}

const allCookies = async (storeId) => {
  // With and without a partition; an older Chrome does not know the word.
  try {
    return await chrome.cookies.getAll({ storeId, partitionKey: {} });
  } catch {
    return chrome.cookies.getAll({ storeId });
  }
};

const addressOf = (cookie) => `http${cookie.secure ? "s" : ""}://${cookie.domain.replace(/^\./, "")}${cookie.path}`;

const nameOf = (c) => JSON.stringify([c.domain, c.path, c.name, c.partitionKey ?? null]);

/** Remove the cookies of that jar that `which` says. True if none of them is left. */
async function empty(storeId, which = () => true) {
  for (const cookie of (await allCookies(storeId)).filter(which)) {
    const one = { url: addressOf(cookie), name: cookie.name, storeId };
    if (cookie.partitionKey) one.partitionKey = cookie.partitionKey;
    await chrome.cookies.remove(one).catch(() => {});
  }
  return !(await allCookies(storeId)).some(which);
}

/** Runs in the page: what the site keeps there beside its cookies. */
async function emptyPage() {
  try {
    localStorage.clear();
    sessionStorage.clear();
    for (const { name } of await indexedDB.databases()) {
      await new Promise((resolve) => {
        const request = indexedDB.open(name);
        request.onerror = resolve;
        request.onsuccess = () => {
          const db = request.result;
          const stores = [...db.objectStoreNames];
          if (!stores.length) return resolve(db.close());
          // Emptied and not deleted: that would wait for the page to let go of it.
          const tx = db.transaction(stores, "readwrite");
          for (const store of stores) tx.objectStore(store).clear();
          tx.oncomplete = tx.onerror = tx.onabort = () => resolve(db.close());
        };
      });
      indexedDB.deleteDatabase(name);
    }
    for (const key of await caches.keys()) await caches.delete(key);
    for (const worker of await navigator.serviceWorker.getRegistrations()) await worker.unregister();
  } catch {
    // none here
  }
}

/** Do that in every page of the tab. A page that shows a message box answers nothing, so not for ever. */
const emptyTab = (id) =>
  Promise.race([
    chrome.scripting.executeScript({ target: { tabId: id, allFrames: true }, injectImmediately: true, func: emptyPage }).catch(() => {}),
    new Promise((r) => setTimeout(r, 1_500)),
  ]);

const isOf = ({ host, site }) => (cookie) => {
  const at = cookie.domain.replace(/^\./, "");
  return at === host || Boolean(site && (at === site || at.endsWith(`.${site}`)));
};

export class PrivateWindow {
  /** Throws, in words for the agent, where it cannot be had. */
  static async open(url, where) {
    const own = new PrivateWindow();
    own.where = where; // { host, site }: whose cookies these are
    if ((await privateTabs()).length) throw new Error("another Incognito window is open in this Chrome, and all of them share their sign-ins. Close it, then ask again");
    own.tabs = new Set();
    own.lost = null; // why the window was given up, once it was
    own.early = []; // tabs that opened before it was known which is ours
    chrome.tabs.onCreated.addListener(own.came);
    chrome.tabs.onRemoved.addListener(own.went);
    try {
      const made = await chrome.windows.create({ incognito: true, url, focused: false });
      const tab = made?.tabs?.[0];
      if (!tab?.incognito) throw new Error("Chrome did not open an Incognito window");
      own.windowId = made.id;
      own.tabId = tab.id;
      own.tabs.add(tab.id);
      await noteWindow({ id: made.id, ...where });
      for (const early of own.early.splice(0)) own.came(early);
      own.storeId = await jar();
      if ((await privateTabs()).some((t) => !own.tabs.has(t.id))) own.giveUp();
      if (own.lost) throw new Error(own.lost);
      return own;
    } catch (e) {
      await own.close();
      throw e;
    }
  }

  came = (tab) => {
    if (!tab.incognito) return;
    if (this.tabId === undefined) return void this.early.push(tab); // it may be this window's own
    if (this.tabs.has(tab.id)) return;
    // One the sign-in page opened itself belongs to it.
    if (tab.windowId === this.windowId || this.tabs.has(tab.openerTabId)) return void this.tabs.add(tab.id);
    this.giveUp("Another Incognito window was opened meanwhile. All of them share their sign-ins, so this one is closed and what it held removed. To be sure that nothing is left, the user closes every Incognito window");
  };

  went = (tabId) => {
    if (tabId === this.tabId) this.giveUp(WINDOW_CLOSED);
  };

  /** Stop, whatever it is at. Nothing more is put into it (`lost`), and it closes itself. */
  giveUp(why) {
    if (this.lost) return;
    this.lost = why;
    this.onLost?.();
    // The cookies first: whoever has the other window shares them from this moment on.
    this.known = this.storeId
      ? allCookies(this.storeId)
          .then(async (all) => {
            const known = new Set(all.map(nameOf));
            await empty(this.storeId, (c) => known.has(nameOf(c)));
            return known;
          })
          .catch(() => null)
      : null;
    if (this.tabId !== undefined) emptyTab(this.tabId).then(() => chrome.tabs.remove(this.tabId)).catch(() => {});
  }

  /** The cookies of the site, and nothing from other sites. `isOurs` says which hosts belong to it. */
  async cookies(isOurs) {
    return (await chrome.cookies.getAll({ storeId: this.storeId })).filter((c) => isOurs(c.domain.replace(/^\./, "")));
  }

  /** Close it, signed in nowhere. True if nothing is left of it. */
  async close() {
    chrome.tabs.onCreated.removeListener(this.came);
    chrome.tabs.onRemoved.removeListener(this.went); // from here on it is this that closes it
    let clean = true;
    try {
      const left = (await privateTabs()).filter((t) => this.tabs.has(t.id));
      for (const { id } of left) {
        await emptyTab(id);
        // Off the site first: a page still running could be given new cookies.
        await chrome.tabs.update(id, { url: "about:blank" }).catch(() => {});
      }
      const known = await this.known;
      const which = known ? (c) => known.has(nameOf(c)) || isOf(this.where)(c) : () => true;
      let storeId = await jar();
      if (storeId !== null) clean = await empty(storeId, which);
      for (const { id } of left) await chrome.tabs.remove(id).catch(() => {});
      storeId = await jar();
      if (storeId !== null) {
        // Somebody else's window keeps the jar. What the page sent as it closed may still be answered.
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 1_000));
          if ((await jar()) !== storeId) break;
          clean = await empty(storeId, known ? which : isOf(this.where));
        }
      }
      clean &&= !(await privateTabs()).some((t) => this.tabs.has(t.id));
      if (clean) await forgetWindow();
    } catch {
      clean = false; // the note stays, and it is tried again
    }
    return clean;
  }
}

/** A window this extension opened and did not live to close. */
export async function closeLeftOver() {
  const noted = await notedWindow();
  if (!noted || !(await isAllowed())) return;
  const own = new PrivateWindow();
  own.where = noted;
  const open = await privateTabs();
  own.tabs = new Set(open.filter((t) => t.windowId === noted.id).map((t) => t.id));
  // Beside somebody else's window, only what is this site's. With none open, Chrome has emptied the jar itself.
  if (open.some((t) => !own.tabs.has(t.id))) own.known = Promise.resolve(new Set());
  if (open.length) await own.close();
  else await forgetWindow();
}
