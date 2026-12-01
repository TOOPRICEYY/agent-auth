import * as SecureStore from "expo-secure-store";

/** One computer this phone approves for. A phone can be paired with several. */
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

// Each pairing is its own entry, with an index beside them: secure storage
// has a small size limit per value on some systems.
const INDEX = "agentauth.pairings";
const entry = (brokerId: string) => `agentauth.pairing.${brokerId.replace(/[^A-Za-z0-9._-]/g, "_")}`;

async function index(): Promise<string[]> {
  const raw = await SecureStore.getItemAsync(INDEX);
  return raw ? (JSON.parse(raw) as string[]) : [];
}

export async function loadPairings(): Promise<Pairing[]> {
  const found: Pairing[] = [];
  for (const brokerId of await index()) {
    const raw = await SecureStore.getItemAsync(entry(brokerId));
    if (raw) found.push(JSON.parse(raw) as Pairing);
  }
  return found;
}

/** Add a computer, or replace the entry for one paired before. */
export async function savePairing(pairing: Pairing): Promise<void> {
  await SecureStore.setItemAsync(entry(pairing.brokerId), JSON.stringify(pairing));
  const ids = await index();
  if (!ids.includes(pairing.brokerId)) await SecureStore.setItemAsync(INDEX, JSON.stringify([...ids, pairing.brokerId]));
}

export async function removePairing(brokerId: string): Promise<void> {
  await SecureStore.deleteItemAsync(entry(brokerId));
  await SecureStore.setItemAsync(INDEX, JSON.stringify((await index()).filter((id) => id !== brokerId)));
}

export async function clearPairings(): Promise<void> {
  for (const brokerId of await index()) await SecureStore.deleteItemAsync(entry(brokerId));
  await SecureStore.deleteItemAsync(INDEX);
}
