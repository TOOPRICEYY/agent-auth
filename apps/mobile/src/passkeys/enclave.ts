import * as Crypto from "expo-crypto";
import * as SecureStore from "expo-secure-store";

import { createKey, removeKey, signWithKey } from "../../modules/enclave-passkeys";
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

/**
 * Do the ceremony the plan describes, with Face ID. Returns the result to put
 * in the signed decision, and an undo for a new key whose answer never got
 * sent (so a failed approval does not leave an orphan key behind).
 */
export async function perform(
  request: ApprovalRequest,
  plan: CeremonyPlan,
  brokerId: string,
): Promise<{ result: WebAuthnResult; undo: () => Promise<void> }> {
  if (plan.op === "get") {
    const signature = await signWithKey(
      plan.passkey.credentialId,
      b64uEncode(plan.message),
      `Sign in to ${plan.rpId} with the agent's passkey`,
    );
    return { result: getResult(plan, b64uDecode(signature)), undo: async () => {} };
  }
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
