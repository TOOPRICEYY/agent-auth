import { expect, it, vi } from "vitest";

const store = new Map<string, string>();
const slow = <T>(v: T) => new Promise<T>((r) => setTimeout(() => r(v), 2));
vi.mock("expo-secure-store", () => ({
  getItemAsync: (k: string) => slow(store.get(k) ?? null),
  setItemAsync: (k: string, v: string) => slow(void store.set(k, v)),
  deleteItemAsync: (k: string) => slow(void store.delete(k)),
}));

const { loadPairings, removePairing, savePairing, updatePairing } = await import("../storage/pairingStore");
const pairing = {
  deviceId: "dev", deviceName: "Phone", relay: "https://r", mailbox: "m", deviceToken: "t", brokerId: "brk_1", brokerPublicKey: "k", pairedAt: 1,
};

it("keeps both of two changes made at once", async () => {
  await savePairing(pairing);
  await Promise.all([updatePairing("brk_1", { computerName: "Mac mini" }), updatePairing("brk_1", { push: false })]);
  expect(await loadPairings()).toEqual([{ ...pairing, computerName: "Mac mini", push: false }]);
});

it("does not bring an unpaired computer back", async () => {
  await removePairing("brk_1");
  await updatePairing("brk_1", { push: true });
  expect(await loadPairings()).toEqual([]);
});
