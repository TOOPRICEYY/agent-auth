import { registerForPush, setPushTarget } from "@/notifications/push";
import { RelayClient } from "@/relay/client";
import { deviceCard, ensureIdentity } from "@/storage/identity";
import { type Pairing, loadPairings, savePairing } from "@/storage/pairingStore";

import { type PairingDevice, pairingProof, parseOffer } from "./offer";

/**
 * Scan result in, paired phone out. See agent_auth/pairing.py for why it is
 * safe over an untrusted relay.
 *
 * The phone presents the same id and keys to every computer (see
 * storage/identity.ts), so pairing a second computer adds an entry and
 * changes nothing about the first.
 */
export async function pairFromQr(uri: string): Promise<Pairing> {
  const offer = parseOffer(uri);
  await loadPairings(); // runs the upgrade from the single-computer layout before identity is touched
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
  return pairing;
}

/**
 * Tell a newly paired computer's relay where to ring. Asks for notification
 * permission the first time. Returns false when requests will only show while
 * the app is open (permission refused, or the relay has no push set up).
 */
export async function setUpPush(pairing: Pairing): Promise<boolean> {
  const relay = new RelayClient(pairing.relay, pairing.mailbox, pairing.deviceToken);
  return (await setPushTarget(relay, await registerForPush())) !== null;
}

/**
 * Tell every paired computer's relay where to ring, at each launch. Apple can
 * change a device token, and a phone paired before push was set up starts
 * getting pushes without pairing again.
 */
export async function refreshPushTargets(): Promise<void> {
  const pairings = await loadPairings();
  if (pairings.length === 0) return;
  const targets = await registerForPush();
  if (targets.length === 0) return;
  await Promise.all(
    pairings.map((p) => setPushTarget(new RelayClient(p.relay, p.mailbox, p.deviceToken), targets).catch(() => null)),
  );
}
