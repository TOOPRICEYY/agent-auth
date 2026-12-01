import * as SecureStore from "expo-secure-store";

import type { BrowserCard } from "@/fill/fill";
import { utf8 } from "@/protocol/base64url";
import { sha256B64u } from "@/protocol/canonical";

/**
 * Chrome extensions this phone has pinned by scanning their code. Only these
 * can receive a login. Each is its own entry with an index beside them, as
 * for pairings: secure storage has a small size limit per value on some systems.
 */
export interface PinnedBrowser extends BrowserCard {
  pinnedAt: number;
}

const INDEX = "agentauth.browsers";
const idOf = (encPublicKey: string) => sha256B64u(utf8(encPublicKey)).slice(0, 22);
const entry = (id: string) => `agentauth.browser.${id}`;

async function index(): Promise<string[]> {
  const raw = await SecureStore.getItemAsync(INDEX);
  return raw ? (JSON.parse(raw) as string[]) : [];
}

export async function loadBrowsers(): Promise<PinnedBrowser[]> {
  const found: PinnedBrowser[] = [];
  for (const id of await index()) {
    const raw = await SecureStore.getItemAsync(entry(id));
    if (raw) found.push(JSON.parse(raw) as PinnedBrowser);
  }
  return found;
}

export async function findBrowser(encPublicKey: string): Promise<PinnedBrowser | null> {
  const raw = await SecureStore.getItemAsync(entry(idOf(encPublicKey)));
  if (!raw) return null;
  const browser = JSON.parse(raw) as PinnedBrowser;
  return browser.enc_public_key === encPublicKey ? browser : null;
}

export async function pinBrowser(card: BrowserCard): Promise<PinnedBrowser> {
  const browser: PinnedBrowser = { ...card, pinnedAt: Math.floor(Date.now() / 1000) };
  const id = idOf(card.enc_public_key);
  await SecureStore.setItemAsync(entry(id), JSON.stringify(browser));
  const ids = await index();
  if (!ids.includes(id)) await SecureStore.setItemAsync(INDEX, JSON.stringify([...ids, id]));
  return browser;
}

export async function forgetBrowser(encPublicKey: string): Promise<void> {
  const id = idOf(encPublicKey);
  await SecureStore.deleteItemAsync(entry(id));
  await SecureStore.setItemAsync(INDEX, JSON.stringify((await index()).filter((x) => x !== id)));
}
