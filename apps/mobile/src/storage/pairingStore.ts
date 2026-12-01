import * as SecureStore from "expo-secure-store";

/** The computer this phone approves for. One for now; a list is the obvious next step. */
export interface Pairing {
  deviceId: string;
  deviceName: string;
  relay: string;
  mailbox: string;
  deviceToken: string;
  brokerId: string;
  brokerPublicKey: string;
  pairedAt: number;
}

const KEY = "agentauth.pairing";

export async function loadPairing(): Promise<Pairing | null> {
  const raw = await SecureStore.getItemAsync(KEY);
  return raw ? (JSON.parse(raw) as Pairing) : null;
}

export async function savePairing(pairing: Pairing): Promise<void> {
  await SecureStore.setItemAsync(KEY, JSON.stringify(pairing));
}

export async function clearPairing(): Promise<void> {
  await SecureStore.deleteItemAsync(KEY);
}
