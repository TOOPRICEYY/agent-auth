/**
 * The virtual phone: the app's own logic with a scripted thumb.
 *
 * Everything that decides what a phone signs, seals or refuses is imported
 * from src/, unchanged: pairing, request verification, key release, fill and
 * session decisions, approver endorsements, the admin client and its read
 * sessions, storage. What is replaced is only what needs a real iPhone:
 * the Keychain (a JSON file), Face ID (a counter that can be told to cancel),
 * the camera (a URI handed in), and APNs (an ntfy-style doorbell that the
 * relay rings on this process's own port).
 *
 * The sandbox drives it over plain HTTP on loopback. See sandbox/README.md.
 *
 *   POST /pair        {uri}                         what scanning the computer's QR code does
 *   POST /scan        {uri}                         scanning Chrome's code or another device's code
 *   GET  /inbox                                     what the Home screen would list, verified
 *   POST /decide      {id, verdict, scope?, ttl_s?, otp?, never?}
 *   POST /admin       {op, args?, write?, prompt?, interactive?}
 *   POST /biometrics  {cancel_next}                 make the next Face ID prompts fail
 *   GET  /card                                      this device's own code, for another approver to scan
 *   GET  /state                                     pairings, prompts, pushes, refusals
 *   POST /ntfy/<topic>                              the relay's push lands here (the doorbell)
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { AdminClient } from "@/admin/client";
import { buildDecision } from "@/approvals/decide";
import { fetchInbox, relayFor } from "@/approvals/inbox";
import { buildFillDecision, isBrowserCard, parseBrowserCard } from "@/fill/fill";
import { pairingProof, parseOffer, type PairingDevice } from "@/pairing/offer";
import { RelayClient } from "@/relay/client";
import { buildSessionDecision } from "@/session/session";
import { findBrowser, pinBrowser } from "@/storage/browserStore";
import { deviceCard, ensureIdentity, loadIdentity } from "@/storage/identity";
import { loadPairings, savePairing, type Pairing } from "@/storage/pairingStore";
import { buildTransferDecision, deviceCardUri, parseDeviceCard, type DeviceCard } from "@/transfer/transfer";
import * as Crypto from "expo-crypto";

import { cancelNextPrompts, prompts } from "./shims/biometric";

const PORT = Number(process.env.PHONE_PORT ?? 7700);
// The topic this phone registers with the relay. The relay rings
// NTFY_URL/<topic>, and NTFY_URL points here.
const TOPIC = process.env.PHONE_PUSH_TOPIC ?? "sandbox-phone";
// "apns", as the app has it, where only the registration matters: nothing rings then.
const PUSH = (process.env.PHONE_PUSH ?? "ntfy") as "ntfy" | "apns";
// "mac" plays a Mac approver at the protocol level (the real one is the Swift
// app in apps/mac, which this does not run): same messages, its kind and
// machine signed into pairing and endorsement.
const KIND = (process.env.PHONE_KIND ?? "phone") as "phone" | "mac";
const MACHINE = process.env.PHONE_MACHINE ?? "";

interface Push {
  at: number;
  topic: string;
  title: string;
  body: string;
  click: string;
}

const pushes: Push[] = [];
const refusals: string[] = [];
const scannedDevices: DeviceCard[] = [];

/**
 * iOS App Transport Security: an app gets no plain-http connections unless it
 * declares an exception, and this one declares none. Mirrored so the sandbox
 * catches a relay address the real phone would refuse.
 */
function atsAllows(url: string): boolean {
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
}

async function pair(uri: string): Promise<Pairing> {
  const offer = parseOffer(uri);
  if (!atsAllows(offer.relay)) throw new Refused(`iOS refuses ${offer.relay}: plain http is blocked by App Transport Security`);
  // As src/pairing/pair.ts, with the push registration swapped for the doorbell.
  await loadPairings();
  const identity = await ensureIdentity();
  const device: PairingDevice = { ...(await deviceCard(identity)), kind: KIND, machine_id: MACHINE };
  const relay = new RelayClient(offer.relay, offer.mailbox, offer.device_token);
  await relay.sendPairing({ ...device, proof: pairingProof(offer.secret, device) });
  await relay.setPushTarget(PUSH, TOPIC);
  const pairing: Pairing = {
    deviceId: identity.deviceId,
    deviceName: identity.name,
    relay: offer.relay,
    mailbox: offer.mailbox,
    deviceToken: offer.device_token,
    brokerId: offer.broker_id,
    brokerPublicKey: offer.broker_pub,
    pairedAt: Math.floor(Date.now() / 1000),
  };
  await savePairing(pairing);
  return pairing;
}

async function scan(uri: string): Promise<Record<string, unknown>> {
  if (isBrowserCard(uri)) {
    const pinned = await pinBrowser(parseBrowserCard(uri));
    return { pinned: "browser", name: pinned.name };
  }
  const card = parseDeviceCard(uri);
  scannedDevices.push(card);
  return { pinned: "device", device_id: card.device_id, kind: card.kind };
}

/** One line per pending item, as the Home screen lists them, with what the detail screen shows. */
async function inbox() {
  const box = await fetchInbox(await loadPairings());
  const items: Record<string, unknown>[] = [];
  for (const { signed } of box.requests) {
    const r = signed.request;
    items.push({ kind: "approval", id: r.id, origin: r.origin, account: r.account, methods: r.methods, reason: r.reason, max_ttl_s: r.max_ttl_s, wants_otp: r.wants_otp, webauthn: !!r.webauthn });
  }
  for (const { signed } of box.fills) {
    const r = signed.request;
    items.push({ kind: "fill", id: r.id, origin: r.origin, account: r.account, methods: r.methods, code: r.browser.code, asked_by: r.asked_by ?? "person", reason: r.reason ?? "", wants_otp: r.wants_otp });
  }
  for (const { signed } of box.sessions) {
    const r = signed.request;
    items.push({ kind: "session", id: r.id, origin: r.origin, account: r.account, methods: r.methods, code: r.browser.code, asked_by: r.asked_by, reason: r.reason });
  }
  for (const { signed } of box.transfers) {
    const r = signed.request;
    items.push({ kind: "transfer", id: r.id, new_device: r.new_device, items: r.items.length });
  }
  for (const { signed } of box.handoffs) {
    const r = signed.request as unknown as { id: string; url?: string; origin?: string };
    items.push({ kind: "handoff", id: r.id, origin: r.origin ?? r.url ?? "" });
  }
  return { items, dropped: box.dropped, unreachable: box.unreachable };
}

class Refused extends Error {}

interface DecideBody {
  id: string;
  verdict: "approve" | "deny";
  scope?: "once" | "timed";
  ttl_s?: number;
  otp?: string;
  never?: boolean;
}

/** What each detail screen's Approve / Deny button does (app/approval, fill, session, transfer). */
async function decide(body: DecideBody) {
  const box = await fetchInbox(await loadPairings());
  const identity = await loadIdentity();
  if (!identity) throw new Refused("this phone is not paired");
  const now = Math.floor(Date.now() / 1000);
  const random = Crypto.getRandomBytes;
  const { verdict } = body;

  const approval = box.requests.find((e) => e.signed.request.id === body.id);
  if (approval) {
    const { request } = approval.signed;
    if (request.webauthn) throw new Refused("enclave passkeys are not simulated; see sandbox/README.md");
    const prompt = verdict === "approve" ? `Approve sign-in to ${request.origin}` : "Deny sign-in";
    const signed = await identity.key.unlock(prompt, (k) => {
      const decision = buildDecision(request, approval.pairing.deviceId, { verdict, scope: body.scope, ttlS: body.ttl_s, otp: body.otp }, now, { open: k.open, random });
      return { decision, sig: k.sign(decision) };
    });
    await relayFor(approval.pairing).decide(request.id, signed);
    return { sent: "approval", keys: signed.decision.keys.length };
  }

  const fill = box.fills.find((e) => e.signed.request.id === body.id);
  if (fill) {
    const { request } = fill.signed;
    const pinned = await findBrowser(request.browser.enc_public_key);
    if (verdict === "approve" && !pinned) throw new Refused("this Chrome is not linked: scan its code first");
    const prompt = verdict === "approve" ? `Fill ${request.origin} in Chrome` : "Deny";
    const signed = await identity.key.unlock(prompt, (k) => {
      const decision = buildFillDecision(request, fill.pairing.deviceId, verdict, now, pinned ?? undefined, { open: k.open, random }, body.otp, body.never ?? false);
      return { decision, sig: k.sign(decision) };
    });
    await relayFor(fill.pairing).decide(request.id, signed);
    return { sent: "fill", keys: signed.decision.keys.length };
  }

  const session = box.sessions.find((e) => e.signed.request.id === body.id);
  if (session) {
    const { request } = session.signed;
    const pinned = await findBrowser(request.browser.enc_public_key);
    if (verdict === "approve" && !pinned) throw new Refused("this Chrome is not linked: scan its code first");
    const prompt = verdict === "approve" ? `Sign Chrome in to ${request.origin}` : "Deny";
    const signed = await identity.key.unlock(prompt, (k) => {
      const decision = buildSessionDecision(request, session.pairing.deviceId, verdict, now, pinned ?? undefined, { open: k.open, random }, body.never ?? false);
      return { decision, sig: k.sign(decision) };
    });
    await relayFor(session.pairing).decide(request.id, signed);
    return { sent: "session", keys: signed.decision.keys.length };
  }

  const transfer = box.transfers.find((e) => e.signed.request.id === body.id);
  if (transfer) {
    const { request } = transfer.signed;
    const card = scannedDevices.find((c) => c.device_id === request.new_device.device_id);
    if (verdict === "approve" && !card) throw new Refused("scan the new device's code first");
    const prompt = verdict === "approve" ? `Make ${request.new_device.name} an approver` : "Deny";
    const out = await identity.key.unlock(prompt, (k) => {
      const built = buildTransferDecision(request, transfer.pairing.deviceId, verdict, now, card, { open: k.open, random });
      return {
        ...built,
        sig: k.sign(built.decision),
        signedEndorsement: built.endorsement ? { endorsement: built.endorsement, sig: k.sign(built.endorsement) } : undefined,
      };
    });
    await relayFor(transfer.pairing).decide(request.id, {
      decision: out.decision,
      sig: out.sig,
      ...(out.signedEndorsement ? { endorsement: out.signedEndorsement } : {}),
    });
    return { sent: "transfer", keys: out.decision.keys.length, skipped: out.skipped };
  }

  throw new Refused(`no verified request ${body.id} on this phone`);
}

interface AdminBody {
  op: string;
  args?: Record<string, unknown>;
  write?: boolean;
  prompt?: string;
  interactive?: boolean;
  broker_id?: string;
  /** vault.put: secrets as UTF-8 strings; sealed by the client as the app does. */
  secrets?: Record<string, string>;
}

async function admin(body: AdminBody) {
  const pairings = await loadPairings();
  const pairing = body.broker_id ? pairings.find((p) => p.brokerId === body.broker_id) : pairings[0];
  if (!pairing) throw new Refused("not paired with that computer");
  const client = new AdminClient(pairing);
  if (body.write) {
    const secrets = body.secrets ? Object.fromEntries(Object.entries(body.secrets).map(([k, v]) => [k, new TextEncoder().encode(v)])) : undefined;
    return client.write(body.prompt ?? body.op, body.op, body.args ?? {}, secrets);
  }
  return client.read(body.op, body.args ?? {}, body.interactive ?? false);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

function send(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://phone");
  try {
    const raw = req.method === "POST" ? await readBody(req) : "";
    if (url.pathname.startsWith("/ntfy/") && req.method === "POST") {
      // The doorbell. Recorded exactly as it arrived, so the sandbox can check
      // that a push says nothing about the site (ARCHITECTURE.md, "Push is a doorbell").
      pushes.push({
        at: Date.now(),
        topic: decodeURIComponent(url.pathname.slice("/ntfy/".length)),
        title: String(req.headers["title"] ?? ""),
        body: raw,
        click: String(req.headers["click"] ?? ""),
      });
      return send(res, 200, { ok: true });
    }
    const body = raw ? JSON.parse(raw) : {};
    if (req.method === "GET" && url.pathname === "/health") return send(res, 200, { ok: true });
    if (req.method === "GET" && url.pathname === "/state") {
      const pairings = await loadPairings();
      const identity = await loadIdentity();
      return send(res, 200, {
        device_id: identity?.deviceId ?? null,
        pairings: pairings.map((p) => ({ broker_id: p.brokerId, relay: p.relay })),
        prompts,
        pushes,
        refusals,
      });
    }
    if (req.method === "GET" && url.pathname === "/card") {
      // The code this device shows for an existing approver to scan (Settings, "Show this phone's code").
      const identity = await ensureIdentity();
      return send(res, 200, { uri: deviceCardUri({ ...(await deviceCard(identity)), kind: KIND, machine_id: MACHINE }) });
    }
    if (req.method === "GET" && url.pathname === "/inbox") return send(res, 200, await inbox());
    if (req.method === "POST" && url.pathname === "/pair") {
      const p = await pair(body.uri);
      return send(res, 200, { broker_id: p.brokerId, device_id: p.deviceId });
    }
    if (req.method === "POST" && url.pathname === "/scan") return send(res, 200, await scan(body.uri));
    if (req.method === "POST" && url.pathname === "/decide") return send(res, 200, await decide(body));
    if (req.method === "POST" && url.pathname === "/admin") return send(res, 200, { result: await admin(body) });
    if (req.method === "POST" && url.pathname === "/biometrics") {
      cancelNextPrompts(Number(body.cancel_next ?? 0));
      return send(res, 200, { ok: true });
    }
    send(res, 404, { error: "no such route" });
  } catch (e) {
    const message = e instanceof Error ? `${e.constructor.name}: ${e.message}` : String(e);
    if (e instanceof Refused) refusals.push(message);
    send(res, e instanceof Refused ? 409 : 500, { error: message });
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`virtual phone listening on 127.0.0.1:${PORT}`);
});
