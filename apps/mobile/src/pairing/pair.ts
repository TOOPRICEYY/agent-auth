import { type PushTarget, registerForPush, setPushTarget } from "@/notifications/push";
import { RelayClient } from "@/relay/client";
import { deviceCard, ensureIdentity } from "@/storage/identity";
import { AdminClient } from "@/admin/client";
import { type Pairing, loadPairings, removePairing, savePairing, updatePairing } from "@/storage/pairingStore";

import { type PairingDevice, pairingProof, parseOffer } from "./offer";

/**
 * Scan result in, paired phone out. See agent_auth/pairing.py for why it is
 * safe over an untrusted relay.
 *
 * The phone presents the same id and keys to every computer (see
 * storage/identity.ts), so pairing a second computer adds an entry and
 * changes nothing about the first.
 */
export async function pairFromQr(uri: string): Promise<{ pairing: Pairing; replaced?: Pairing }> {
  const offer = parseOffer(uri);
  // Also runs the upgrade from the single-computer layout before identity is touched.
  const replaced = (await loadPairings()).find((p) => p.brokerId === offer.broker_id);
  const identity = await ensureIdentity();
  const device: PairingDevice = { ...(await deviceCard(identity)), kind: "phone", machine_id: "" };

  const relay = new RelayClient(offer.relay, offer.mailbox, offer.device_token);
  await relay.sendPairing({ ...device, proof: pairingProof(offer.secret, device) });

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
  // Saved before anything else is asked: the computer has this phone on record
  // from the line above, and the notification question below can be left
  // unanswered or the app closed over it.
  await savePairing(pairing);
  AdminClient.forget(pairing.brokerId); // what an earlier pairing with it learned
  return { pairing, replaced };
}

/**
 * Tell a newly paired computer's relay where to ring. Asks for notification
 * permission the first time. Returns false when requests will only show while
 * the app is open (permission refused, or the relay has no push set up).
 */
export async function setUpPush(pairing: Pairing): Promise<boolean> {
  return register(pairing, await registerForPush());
}

async function register(pairing: Pairing, targets: PushTarget[]): Promise<boolean> {
  const relay = new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);
  const rings = (await setPushTarget(relay, targets)) !== null;
  // Kept, so the home screen can say so: a relay that rings nobody looks exactly like a quiet day.
  await updatePairing(pairing.brokerId, { push: rings });
  return rings;
}

/**
 * Whether the computer took the pairing. The relay accepts a pairing for a
 * code nobody is waiting on any more, so only the computer can say. One it
 * says it does not have is removed again, and whatever it replaced comes back.
 */
export async function confirmPairing(pairing: Pairing, replaced?: Pairing): Promise<"approver" | "waiting" | "unknown" | "unanswered"> {
  try {
    const standing = await new AdminClient(pairing).greet();
    if (standing === "unknown") {
      if (replaced) await savePairing(replaced);
      else await removePairing(pairing.brokerId);
    }
    return standing;
  } catch {
    return "unanswered"; // not running, too old to say, or Face ID was cancelled
  }
}

/**
 * Tell every paired computer's relay where to ring, whenever the app is opened. Apple can
 * change a device token, and a phone paired before push was set up starts
 * getting pushes without pairing again, as does one whose relay had push off.
 */
export async function refreshPushTargets(): Promise<void> {
  const pairings = await loadPairings();
  if (pairings.length === 0) return;
  const targets = await registerForPush();
  if (targets.length === 0) return;
  await Promise.all(pairings.map((p) => register(p, targets).catch(() => false)));
}
