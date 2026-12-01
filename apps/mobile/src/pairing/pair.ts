import * as Crypto from "expo-crypto";
import * as Device from "expo-device";

import { SoftwareDeviceKey } from "@/crypto/deviceKey";
import { registerForPush } from "@/notifications/push";
import { RelayClient } from "@/relay/client";
import { type Pairing, savePairing } from "@/storage/pairingStore";

import { pairingProof, parseOffer } from "./offer";

/** Scan result in, paired phone out. See agent_auth/pairing.py for why it is safe over an untrusted relay. */
export async function pairFromQr(uri: string): Promise<Pairing> {
  const offer = parseOffer(uri);

  const key = await SoftwareDeviceKey.create();
  const device = {
    device_id: `dev_${Crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`,
    name: Device.deviceName ?? Device.modelName ?? "Phone",
    public_key: await key.publicKey(),
    enc_public_key: await key.encPublicKey(),
  };

  const relay = new RelayClient(offer.relay, offer.mailbox, offer.device_token);
  await relay.sendPairing({ ...device, proof: pairingProof(offer.secret, device) });

  const pushToken = await registerForPush();
  if (pushToken) await relay.setPushTarget("expo", pushToken);

  const pairing: Pairing = {
    deviceId: device.device_id,
    deviceName: device.name,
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
