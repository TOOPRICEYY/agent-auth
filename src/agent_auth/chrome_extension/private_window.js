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
//   * Before it is closed, all cookies of that set are removed. (Never through
//     chrome.browsingData: called from here, that empties the ordinary profile.)
//   * A note of it is kept until it is closed, so that one left behind by this
//     script being stopped is closed when it runs again.

import { forgetWindow, noteWindow, notedWindow } from "./keys.js";

export const isAllowed = () => chrome.extension.isAllowedIncognitoAccess();

export const HOW_TO_ALLOW =
  "To allow it, the user opens chrome://extensions on this computer once, chooses Details under agent-auth and turns on Allow in Incognito. " +
  "It must stay off for the extension an AI agent drives this Chrome with (Claude), or the agent could read the password there.";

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

/** Remove every cookie of that jar. True if none is left. */
async function empty(storeId) {
  for (const cookie of await allCookies(storeId)) {
    const which = { url: addressOf(cookie), name: cookie.name, storeId };
    if (cookie.partitionKey) which.partitionKey = cookie.partitionKey;
    await chrome.cookies.remove(which).catch(() => {});
  }
  return (await allCookies(storeId)).length === 0;
}

/** Runs in the page: what the site keeps there beside its cookies. */
function emptyPage() {
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    // none here
  }
}

export class PrivateWindow {
  /** Throws, in words for the agent, where it cannot be had. */
  static async open(url) {
    const own = new PrivateWindow();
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
      await noteWindow(made.id);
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
    this.giveUp();
  };

  went = (tabId) => {
    if (tabId === this.tabId) this.lost ??= WINDOW_CLOSED;
  };

  giveUp() {
    if (this.lost) return;
    this.lost = "Another Incognito window was opened meanwhile. All of them share their sign-ins, so this one was closed";
    chrome.tabs.remove(this.tabId).catch(() => {}); // at once: whatever is being typed there has nowhere to go
  }

  /** The cookies of the site, and nothing from other sites. `isOurs` says which hosts belong to it. */
  async cookies(isOurs) {
    return (await chrome.cookies.getAll({ storeId: this.storeId })).filter((c) => isOurs(c.domain.replace(/^\./, "")));
  }

  /** Close it, signed in nowhere. True if nothing is left of it. */
  async close() {
    chrome.tabs.onCreated.removeListener(this.came);
    let clean = true;
    try {
      const left = (await privateTabs()).filter((t) => this.tabs.has(t.id));
      for (const { id } of left) {
        await Promise.race([
          chrome.scripting.executeScript({ target: { tabId: id, allFrames: true }, injectImmediately: true, func: emptyPage }).catch(() => {}),
          new Promise((r) => setTimeout(r, 2_000)), // a page that shows a message box answers nothing
        ]);
        // Off the site first: a page still running could be given new cookies.
        await chrome.tabs.update(id, { url: "about:blank" }).catch(() => {});
      }
      const storeId = await jar();
      if (storeId !== null) clean = await empty(storeId);
      for (const { id } of left) await chrome.tabs.remove(id).catch(() => {});
      const open = await privateTabs();
      clean &&= !open.some((t) => this.tabs.has(t.id));
      if (clean) await forgetWindow();
    } catch {
      clean = false; // the note stays, and it is tried again
    } finally {
      chrome.tabs.onRemoved.removeListener(this.went);
    }
    return clean;
  }
}

/** A window this extension opened and did not live to close. */
export async function closeLeftOver() {
  const windowId = await notedWindow();
  if (windowId === undefined || !(await isAllowed())) return;
  const own = new PrivateWindow();
  own.tabs = new Set((await privateTabs()).filter((t) => t.windowId === windowId).map((t) => t.id));
  if (own.tabs.size) await own.close();
  else await forgetWindow(); // Chrome was closed, and took it along
}
