import * as Crypto from "expo-crypto";
import * as Device from "expo-device";
import * as SecureStore from "expo-secure-store";

import { type DeviceKey, SoftwareDeviceKey } from "@/crypto/deviceKey";
import type { DeviceCard } from "@/transfer/transfer";

/**
 * Who this phone is: one id and one pair of keys, the same for every computer
 * it pairs with.
 *
 * It has to be one identity. Vault keys are sealed to this phone's encryption
 * key and filed under its id, and the vault is synced between computers. A
 * phone that showed up under a different id and key on each computer could
 * only open what was added on that computer.
 */
export interface Identity {
  deviceId: string;
  name: string;
  key: DeviceKey;
}

const KEY = "agentauth.identity";

async function record(): Promise<{ deviceId: string; name: string } | null> {
  const raw = await SecureStore.getItemAsync(KEY);
  return raw ? (JSON.parse(raw) as { deviceId: string; name: string }) : null;
}

export async function loadIdentity(): Promise<Identity | null> {
  const key = await SoftwareDeviceKey.load();
  if (!key) return null;
  // Keys without a record (an interrupted first run): adopt them rather than
  // report "no identity", which would invite generating new ones over them.
  const meta = await record();
  return meta ? { ...meta, key } : ensureIdentity();
}

/**
 * The existing identity, or a new one on first use.
 *
 * Keys that exist are never replaced: they may be the only thing that can
 * unlock a vault. If keys are present without a record, the record is rebuilt
 * around them. (An upgrade from the single-computer version writes the record
 * from its old pairing first; see pairingStore.ts.)
 */
export async function ensureIdentity(): Promise<Identity> {
  const key = (await SoftwareDeviceKey.load()) ?? (await SoftwareDeviceKey.create());
  let meta = await record();
  if (!meta) {
    meta = {
      deviceId: `dev_${Crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`,
      name: Device.deviceName ?? Device.modelName ?? "Phone",
    };
    await SecureStore.setItemAsync(KEY, JSON.stringify(meta));
  }
  return { ...meta, key };
}

export async function deviceCard(identity: Identity): Promise<DeviceCard> {
  return {
    device_id: identity.deviceId,
    name: identity.name,
    public_key: await identity.key.publicKey(),
    enc_public_key: await identity.key.encPublicKey(),
    kind: "phone",
    machine_id: "",
  };
}

/**
 * Destroy this phone's keys. Anything in a vault that only this phone could
 * unlock becomes unreadable for good, so the screens ask twice.
 */
export async function destroyIdentity(): Promise<void> {
  await (await SoftwareDeviceKey.load())?.destroy();
  await SecureStore.deleteItemAsync(KEY);
}
