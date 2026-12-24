import { createKeys, ensureKeys, renameKeys } from "./keys.js";
import { b64uEncode, browserCardUri } from "./lib.js";
import { isAllowed, showSwitch } from "./private_window.js";
import { encode } from "./vendor/uqr.js";

const canvas = document.getElementById("qr");

function draw(keys) {
  const uri = browserCardUri({ name: keys.name, encPublicKey: b64uEncode(keys.publicPoint), pin: keys.pin });
  const { data } = encode(uri, { ecc: "M", border: 3 });
  const cell = Math.max(3, Math.floor(360 / data.length));
  canvas.width = canvas.height = data.length * cell;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000000";
  data.forEach((row, y) => row.forEach((dark, x) => dark && ctx.fillRect(x * cell, y * cell, cell, cell)));
  document.getElementById("name").textContent = `Your phone and the agent call this browser “${keys.name}”.`;
}

draw(await ensureKeys());

document.getElementById("rename").addEventListener("submit", async (event) => {
  event.preventDefault();
  draw(await renameKeys(document.getElementById("new-name").value));
  document.getElementById("rename-note").textContent = "Renamed. Scan the code again for your phone to show the new name.";
});

const reset = document.getElementById("reset");
let armed = false;
reset.addEventListener("click", async () => {
  if (!armed) {
    armed = true;
    reset.textContent = "Really make a new key? Click again";
    return;
  }
  armed = false;
  reset.textContent = "Make a new key";
  draw(await createKeys());
});

const showAllowed = async () => {
  const yes = await isAllowed();
  document.getElementById("switch").hidden = yes;
  const line = document.getElementById("incognito");
  line.className = yes ? "" : "warn";
  line.textContent = yes ? "On for agent-auth. Nothing to do." : "Off. Turn it on to finish setting up: until then some sites cannot be signed in to by phone alone.";
};
showAllowed();
document.getElementById("switch").addEventListener("click", showSwitch);

// -- where the agent may ask ------------------------------------------------------
//
// The switch is Chrome's own site access. Granting it is what lets the
// background script look at, and fill, a page nobody clicked the toolbar
// button on; taking it away ends the listening. Nothing is stored here.

const EVERYWHERE = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
const granted = document.getElementById("granted");
// Chrome counts a cookie without the "Secure" mark as one of the http:// address, also when an https page set it, and
// keeps it from an extension that was granted https:// alone. Pages are looked at and filled on https (and localhost) only.
const LOCAL = /^http:\/\/(localhost|127\.0\.0\.1)\//;
const twin = (pattern) => pattern.replace(/^https:/, "http:");
const withTwins = (patterns) => [...new Set(patterns.flatMap((pattern) => [pattern, twin(pattern)]))];
const note = document.getElementById("grant-note");

async function showGranted() {
  // Chrome counts the address of agent-auth's own page (the content script in the manifest) among these. It is not a
  // site the agent may ask for, and it cannot be taken away here.
  const own = chrome.runtime.getManifest().content_scripts.flatMap((script) => script.matches);
  const origins = ((await chrome.permissions.getAll()).origins ?? []).filter((pattern) => !own.includes(pattern));
  // "http://*/*" covers this computer's own pages too: a row of theirs with a Stop that stops nothing would mislead.
  const local = origins.includes("http://*/*");
  const sites = origins.filter((pattern) => (LOCAL.test(pattern) ? !local : !pattern.startsWith("http:") || !origins.includes(pattern.replace(/^http:/, "https:"))));
  document.getElementById("cookies").hidden = withTwins(sites).every((pattern) => origins.includes(pattern) || origins.includes("http://*/*"));
  granted.replaceChildren(
    ...sites.map((pattern) => {
      const item = document.createElement("li");
      const remove = Object.assign(document.createElement("button"), { textContent: "Stop", className: "quiet" });
      remove.addEventListener("click", async () => {
        await chrome.permissions.remove({ origins: withTwins([pattern]).filter((p) => origins.includes(p)) });
        showGranted();
      });
      item.append(pattern === "https://*/*" ? `Every https site${local ? ", and http://localhost and http://127.0.0.1" : ""} ` : `${pattern.replace(/\/\*$/, "")} `, remove);
      return item;
    }),
  );
  if (origins.length === 0) granted.append(Object.assign(document.createElement("li"), { className: "muted", textContent: "Nowhere yet: the agent cannot ask." }));
}

async function grant(origins) {
  note.textContent = "";
  try {
    // Must be called straight from the click: Chrome shows its own prompt.
    // "cookies" is how a signed-in session is put into this browser without a password coming here.
    if (!(await chrome.permissions.request({ origins: withTwins(origins), permissions: ["cookies"] }))) note.textContent = "Chrome did not grant that.";
  } catch (e) {
    note.textContent = String(e?.message ?? e);
  }
  showGranted();
}

document.getElementById("grant").addEventListener("submit", (event) => {
  event.preventDefault();
  const typed = document.getElementById("site").value.trim();
  const whole = /^(https:\/\/)?\*\./i.test(typed); // "*.example.com": every address of that site
  let url;
  try {
    const plain = whole ? typed.replace("*.", "") : typed;
    url = new URL(/^[a-z]+:\/\//i.test(plain) ? plain : `https://${plain}`);
  } catch {
    note.textContent = "That is not a site address.";
    return;
  }
  const local = url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname);
  if (url.protocol !== "https:" && !local) {
    note.textContent = "Only https sites.";
    return;
  }
  grant([`${url.protocol}//${whole ? "*." : ""}${url.hostname}/*`]);
});
document.getElementById("all-cookies").addEventListener("click", async () => {
  const { origins = [] } = await chrome.permissions.getAll();
  grant(origins.filter((pattern) => pattern.startsWith("https:")));
});
document.getElementById("everywhere").addEventListener("click", () => grant(EVERYWHERE));
showGranted();
