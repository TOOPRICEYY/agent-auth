import * as Crypto from "expo-crypto";
import * as SecureStore from "expo-secure-store";

import { canSignReading, createKey, removeKey, signReading, signWithKey } from "../../modules/enclave-passkeys";
import { isCancelled } from "../crypto/cancelled";
import type { DeviceKey, UnlockedKey } from "../crypto/deviceKey";
import { b64uDecode, b64uEncode } from "../protocol/base64url";
import type { ApprovalRequest, WebAuthnResult } from "../protocol/types";
import { type CeremonyPlan, type StoredPasskey, createResult, getResult } from "./ceremony";

// The list of passkeys this phone made. Public facts only (which site, which
// account); the keys are in the Secure Enclave. One small entry per key plus
// an index, as for pairings, because secure storage values are size-limited.
const INDEX = "agentauth.passkeys";
const entry = (id: string) => `agentauth.passkey.${id}`;

async function ids(): Promise<string[]> {
  const raw = await SecureStore.getItemAsync(INDEX);
  return raw ? (JSON.parse(raw) as string[]) : [];
}

export async function listPasskeys(): Promise<StoredPasskey[]> {
  const out: StoredPasskey[] = [];
  for (const id of await ids()) {
    const raw = await SecureStore.getItemAsync(entry(id));
    if (raw) out.push(JSON.parse(raw) as StoredPasskey);
  }
  return out;
}

async function remember(passkey: StoredPasskey): Promise<void> {
  await SecureStore.setItemAsync(entry(passkey.credentialId), JSON.stringify(passkey));
  const known = await ids();
  if (!known.includes(passkey.credentialId)) {
    await SecureStore.setItemAsync(INDEX, JSON.stringify([...known, passkey.credentialId]));
  }
}

/**
 * Delete a passkey from this phone. The site still lists it; remove it there
 * too, or it simply stops working.
 */
export async function forgetPasskey(credentialId: string): Promise<void> {
  await removeKey(credentialId);
  await SecureStore.deleteItemAsync(entry(credentialId));
  await SecureStore.setItemAsync(INDEX, JSON.stringify((await ids()).filter((i) => i !== credentialId)));
}

type SignIn = Extract<CeremonyPlan, { op: "get" }>;

/**
 * Sign in with a passkey and answer the request with it. One Face ID covers
 * both where the system allows it; otherwise it asks for each.
 */
export async function signInAndUnlock<T>(
  key: DeviceKey,
  plan: SignIn,
  prompt: string,
  use: (key: UnlockedKey, result: WebAuthnResult) => T,
): Promise<T> {
  const id = plan.passkey.credentialId;
  const message = b64uEncode(plan.message);
  if (canSignReading()) {
    let signature = "";
    let shared = true;
    try {
      return await key.unlock(
        prompt,
        (k) => use(k, getResult(plan, b64uDecode(signature))),
        async (item) => {
          try {
            const out = await signReading(id, message, prompt, item);
            signature = out.signature;
            return out.secret ?? null;
          } catch (e) {
            shared = isCancelled(e);
            throw e;
          }
        },
      );
    } catch (e) {
      if (shared) throw e; // cancelled, or failed after the prompt: asking again would be wrong
    }
  }
  const signature = await signWithKey(id, message, `Sign in to ${plan.rpId} with the agent's passkey`);
  return key.unlock(prompt, (k) => use(k, getResult(plan, b64uDecode(signature))));
}

/** Whether approving a passkey sign-in takes one Face ID on this phone. */
export const asksOnce = canSignReading;

/**
 * Make the passkey the plan describes. Returns the result to put in the signed
 * decision, and an undo for a new key whose answer never got sent (so a failed
 * approval does not leave an orphan key behind).
 */
export async function create(
  request: ApprovalRequest,
  plan: Extract<CeremonyPlan, { op: "create" }>,
  brokerId: string,
): Promise<{ result: WebAuthnResult; undo: () => Promise<void> }> {
  const credentialId = Crypto.getRandomBytes(32);
  const id = b64uEncode(credentialId);
  const point = b64uDecode(await createKey(id));
  await remember({
    credentialId: id,
    rpId: plan.rpId,
    origin: request.origin,
    account: request.account,
    userName: plan.userName,
    brokerId,
    createdAt: Math.floor(Date.now() / 1000),
  });
  return { result: createResult(plan.rpId, credentialId, point), undo: () => forgetPasskey(id) };
}
