import { createKeys, ensureKeys } from "./keys.js";
import { b64uEncode, browserCardUri } from "./lib.js";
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
  document.getElementById("name").textContent = `Your phone will call this browser “${keys.name}”.`;
}

draw(await ensureKeys());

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
