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

export async function loadIdentity(): Promise<Identity | null> {
  const raw = await SecureStore.getItemAsync(KEY);
  const key = await SoftwareDeviceKey.load();
  if (!raw || !key) return null;
  return { ...(JSON.parse(raw) as { deviceId: string; name: string }), key };
}

/** The existing identity, or a new one on first use. Never replaces keys that exist. */
export async function ensureIdentity(): Promise<Identity> {
  const existing = await loadIdentity();
  if (existing) return existing;
  const key = await SoftwareDeviceKey.create();
  const meta = {
    deviceId: `dev_${Crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`,
    name: Device.deviceName ?? Device.modelName ?? "Phone",
  };
  await SecureStore.setItemAsync(KEY, JSON.stringify(meta));
  return { ...meta, key };
}

export async function deviceCard(identity: Identity): Promise<DeviceCard> {
  return {
    device_id: identity.deviceId,
    name: identity.name,
    public_key: await identity.key.publicKey(),
    enc_public_key: await identity.key.encPublicKey(),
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
