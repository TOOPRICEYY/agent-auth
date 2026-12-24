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
  /** The computer's name as its broker reports it (status.get), or one set on this phone. */
  computerName?: string;
  /** False when its relay would not ring this phone, true when it will, absent when that is not known. */
  push?: boolean;
}

// Each pairing is its own entry, with an index beside them: secure storage
// has a small size limit per value on some systems.
const INDEX = "agentauth.pairings";
const entry = (brokerId: string) => `agentauth.pairing.${brokerId.replace(/[^A-Za-z0-9._-]/g, "_")}`;

async function index(): Promise<string[]> {
  const raw = await SecureStore.getItemAsync(INDEX);
  return raw ? (JSON.parse(raw) as string[]) : [];
}

const LEGACY = "agentauth.pairing";
const IDENTITY = "agentauth.identity"; // same entry storage/identity.ts reads

/** Carry over the one pairing an earlier version stored, so an upgrade does not look like a fresh install. */
async function migrateLegacy(): Promise<void> {
  const raw = await SecureStore.getItemAsync(LEGACY);
  if (!raw) return;
  const pairing = JSON.parse(raw) as Pairing;
  // The device id lived in the pairing. Keep it: the vault's sealed keys are
  // filed under it, and the keys themselves stay where they are.
  if (!(await SecureStore.getItemAsync(IDENTITY))) {
    await SecureStore.setItemAsync(IDENTITY, JSON.stringify({ deviceId: pairing.deviceId, name: pairing.deviceName }));
  }
  await SecureStore.setItemAsync(entry(pairing.brokerId), raw);
  const ids = await index();
  if (!ids.includes(pairing.brokerId)) await SecureStore.setItemAsync(INDEX, JSON.stringify([...ids, pairing.brokerId]));
  // Removed last: if anything above failed, the next start tries again.
  await SecureStore.deleteItemAsync(LEGACY);
}

// Secure storage is a native round trip per entry, and every screen asks for
// the pairings. They change only through this module, so one read is kept.
let migrated: Promise<void> | null = null;
let cached: Promise<Pairing[]> | null = null;

async function readAll(): Promise<Pairing[]> {
  migrated ??= migrateLegacy();
  await migrated;
  const raws = await Promise.all((await index()).map((brokerId) => SecureStore.getItemAsync(entry(brokerId))));
  return raws.filter((raw): raw is string => !!raw).map((raw) => JSON.parse(raw) as Pairing);
}

export async function loadPairings(): Promise<Pairing[]> {
  cached ??= readAll().catch((e: unknown) => {
    cached = null;
    migrated = null;
    throw e;
  });
  return [...(await cached)];
}

/** What to call a computer on screen: its name, never the bare id when a name is known. */
/** What a computer says of itself, cut to one line: a name must not be able to carry a message or a command. */
export const oneLine = (text: unknown, max: number): string =>
  (typeof text === "string" ? text : "").replace(/[\p{C}\p{Z}\s]+/gu, " ").trim().slice(0, max);

export const computerLabel = (pairing: Pairing): string =>
  oneLine(pairing.computerName, 40) || `computer ${pairing.brokerId.replace(/^brk_/, "").slice(0, 6)}`;

/** Add a computer, or replace the entry for one paired before. */
export async function savePairing(pairing: Pairing): Promise<void> {
  await SecureStore.setItemAsync(entry(pairing.brokerId), JSON.stringify(pairing));
  const ids = await index();
  if (!ids.includes(pairing.brokerId)) await SecureStore.setItemAsync(INDEX, JSON.stringify([...ids, pairing.brokerId]));
  cached = null;
}

/**
 * Change what is remembered about a paired computer. Read again first: it may
 * have been unpaired meanwhile, and saving a stale copy would bring it back.
 */
export function updatePairing(brokerId: string, change: Pick<Partial<Pairing>, "computerName" | "push">): Promise<void> {
  // One at a time: two at once would each read the pairing as it was and undo the other.
  updates = updates.catch(() => undefined).then(() => applyUpdate(brokerId, change));
  return updates;
}

let updates: Promise<void> = Promise.resolve();

async function applyUpdate(brokerId: string, change: Pick<Partial<Pairing>, "computerName" | "push">): Promise<void> {
  const current = (await loadPairings()).find((p) => p.brokerId === brokerId);
  if (!current || Object.entries(change).every(([k, v]) => current[k as keyof Pairing] === v)) return;
  await savePairing({ ...current, ...change });
}

export async function removePairing(brokerId: string): Promise<void> {
  await SecureStore.deleteItemAsync(entry(brokerId));
  await SecureStore.setItemAsync(INDEX, JSON.stringify((await index()).filter((id) => id !== brokerId)));
  cached = null;
}

export async function clearPairings(): Promise<void> {
  for (const brokerId of await index()) await SecureStore.deleteItemAsync(entry(brokerId));
  await SecureStore.deleteItemAsync(INDEX);
  cached = null;
}
