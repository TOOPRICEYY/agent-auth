import { gcm } from "@noble/ciphers/aes.js";

import type { Releaser } from "../approvals/decide";
import { itemInfo, vaultKeyInfo } from "../crypto/sealed";
import { type TotpSeed, usableSeed } from "../otp/totp";
import { b64uDecode } from "../protocol/base64url";
import type { Login } from "./export";
import type { ImportClient } from "./run";

/**
 * Authenticator codes saved before codes stayed on the phone: an approval
 * hands the computer what makes every future code. This turns them into ones
 * only phones open. The computer's copy is deleted when the new one is stored.
 */
export interface SavedCode {
  item: string;
  origin: string;
  account: string;
  epk: string;
  ct: string;
  data: string;
}

export async function loadSaved(client: Pick<ImportClient, "read">): Promise<SavedCode[]> {
  const all: SavedCode[] = [];
  for (let more = true; more; ) {
    const got = await client.read<{ codes: SavedCode[]; more: boolean }>("vault.saved_codes", { after: all.at(-1)?.item ?? "" }, true);
    all.push(...got.codes);
    more = got.more && got.codes.length > 0;
  }
  return all;
}

/** Opened on this phone, each under the address and account it is listed with. */
export function openSaved(saved: SavedCode[], releaser: Releaser): { logins: Login[]; unreadable: string[] } {
  const logins: Login[] = [];
  const unreadable: string[] = [];
  for (const s of saved) {
    let key: Uint8Array | undefined;
    try {
      key = releaser.open({ epk: s.epk, ct: s.ct }, vaultKeyInfo(s.origin, s.account, s.item));
      const raw = b64uDecode(s.data);
      const plain = gcm(key, raw.slice(0, 12), itemInfo(s.origin, s.account, s.item)).decrypt(raw.slice(12));
      const { secret, digits, period, algorithm } = JSON.parse(new TextDecoder().decode(plain)) as TotpSeed;
      plain.fill(0);
      const totp = { secret, digits, period, algorithm };
      if (!usableSeed(totp)) throw new Error("unusable");
      logins.push({ origin: s.origin, label: s.account, totp, passkeys: [], addresses: [] });
    } catch {
      unreadable.push(s.origin);
    } finally {
      key?.fill(0);
    }
  }
  return { logins, unreadable };
}
