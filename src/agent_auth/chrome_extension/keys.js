// This browser's keys, kept in the extension's own IndexedDB.
//
//   privateKey  ECDH P-256, generated here as non-extractable: scripts, this
//               extension's included, can use it to open boxes but can never
//               read it out.
//   pin         32 random bytes shared with the phone through the code on the
//               options page. The phone MACs every answer with it.
//
// What this does not protect against: Chrome writes both to your profile
// folder, so a program running as you that reads that folder can copy them.
// That gets it nothing by itself (a fill still needs your approval on the
// phone, and the phone shows a code you compare), but it is why approvals
// stay on a separate device.

import { b64uEncode } from "./lib.js";

const DB = "agent-auth";
const STORE = "keys";
const ID = "browser";

function open() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function run(mode, fn) {
  return open().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const request = fn(tx.objectStore(STORE));
        tx.oncomplete = () => {
          db.close();
          resolve(request.result);
        };
        tx.onerror = tx.onabort = () => {
          db.close();
          reject(tx.error);
        };
      }),
  );
}

/** The version this extension last reloaded itself for. Kept with the keys, since it has to outlive the reload. */
export const reloadedFor = () => run("readonly", (store) => store.get("reloaded-for"));
export const setReloadedFor = (version) => run("readwrite", (store) => store.put(version, "reloaded-for"));

async function hydrate(row) {
  const macKey = await crypto.subtle.importKey("raw", row.pin, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return { privateKey: row.privateKey, publicPoint: row.publicPoint, macKey, pin: row.pin, name: row.name };
}

export async function loadKeys() {
  const row = await run("readonly", (store) => store.get(ID));
  return row ? hydrate(row) : null;
}

/**
 * Make this browser's keys if it has none. Returns them either way.
 *
 * The options page and the background script both ask on first start. `add`
 * lets only one of them win; the other uses the winner's keys. With two, the
 * code on the page could be for a key already replaced, and the broker would
 * hear two names from one browser.
 */
export async function ensureKeys() {
  const have = await loadKeys();
  if (have) return have;
  const row = await newRow("Chrome");
  try {
    await run("readwrite", (store) => store.add(row, ID));
  } catch (e) {
    const theirs = await loadKeys();
    if (!theirs) throw e;
    return theirs;
  }
  return hydrate(row);
}

/** Call this browser something else. The end of the name comes from its key and stays. */
export async function renameKeys(name) {
  const row = await run("readonly", (store) => store.get(ID));
  const said = name.replace(/\s+/g, " ").trim().slice(0, 40) || "Chrome";
  await run("readwrite", (store) => store.put({ ...row, name: `${said} ${b64uEncode(row.publicPoint.slice(1, 4))}` }, ID));
  return loadKeys();
}

async function newRow(name) {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const publicPoint = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    privateKey: pair.privateKey,
    publicPoint,
    pin: crypto.getRandomValues(new Uint8Array(32)),
    name: `${name} ${b64uEncode(publicPoint.slice(1, 4))}`,
    created: Date.now(),
  };
}

/** New keys. Any phone that scanned the old code no longer recognises this browser. */
export async function createKeys(name = "Chrome") {
  const row = await newRow(name);
  await run("readwrite", (store) => store.put(row, ID));
  return hydrate(row);
}

// Beside the keys, which private window is open (private_window.js). Kept here because it must outlast this script.
const WINDOW = "private-window";
export const noteWindow = (id) => run("readwrite", (store) => store.put(id, WINDOW));
export const notedWindow = () => run("readonly", (store) => store.get(WINDOW));
export const forgetWindow = () => run("readwrite", (store) => store.delete(WINDOW));

// Whether the user was taken to Chrome's switch for that window, which is done once.
const SWITCH = "switch-shown";
export const noteSwitchShown = () => run("readwrite", (store) => store.put(true, SWITCH));
export const wasSwitchShown = () => run("readonly", (store) => store.get(SWITCH));
