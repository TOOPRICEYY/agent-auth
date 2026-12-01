import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { describe, expect, it } from "vitest";

import { buildDecision, checkRequest } from "../approvals/decide";
import { publicKeyOf, signObject, verifyObject } from "../crypto/p256";
import {
  type StoredPasskey,
  authenticatorData,
  createResult,
  getResult,
  planCeremony,
  rpIdMatches,
} from "../passkeys/ceremony";
import { b64uDecode, b64uEncode } from "../protocol/base64url";
import type { SignedRequest } from "../protocol/types";

/**
 * Enclave mode against protocol/testvectors/broker-v1.json ("webauthn"). The
 * Secure Enclave is stood in for by a fixed public test key, so the bytes this
 * builds can be compared with what Python and Swift build.
 */
const VECTORS = new URL("../../../../protocol/testvectors/", import.meta.url);
const broker = JSON.parse(readFileSync(new URL("broker-v1.json", VECTORS), "utf8"));
const wa = broker.webauthn;
const brokerKey = { id: "brk_test", publicKey: broker.broker_public_key as string };
const LIVE = 1_800_000_010;
const DEVICE_SK = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const PASSKEY_SK = b64uDecode(wa.passkey_secret);

const held: StoredPasskey[] = [
  {
    credentialId: wa.stored.credential_id,
    rpId: wa.stored.rp_id,
    origin: wa.stored.origin,
    account: "work",
    userName: "gabriel",
    brokerId: "brk_test",
    createdAt: 1_800_000_000,
  },
];

describe("enclave-mode passkeys", () => {
  it("verifies the broker's ceremony requests", () => {
    for (const v of [wa.get, wa.create]) expect(checkRequest(v as SignedRequest, brokerKey, LIVE)).toBeNull();
  });

  it("builds the same authenticator data and message for a sign-in", () => {
    const plan = planCeremony(wa.get.request, "dev_test", held);
    if (typeof plan === "string" || plan.op !== "get") throw new Error(`refused: ${String(plan)}`);
    expect(b64uEncode(plan.authenticatorData)).toBe(wa.get.authenticator_data);
    expect(b64uEncode(plan.message)).toBe(wa.get.message);
  });

  it("builds the same authenticator data for a new key", () => {
    const plan = planCeremony(wa.create.request, "dev_test", []);
    if (typeof plan === "string" || plan.op !== "create") throw new Error(`refused: ${String(plan)}`);
    expect(plan.userName).toBe("gabriel");
    const result = createResult(plan.rpId, b64uDecode(wa.credential_id), b64uDecode(wa.passkey_public_key));
    expect(result.authenticator_data).toBe(wa.create.authenticator_data);
    expect(result.public_key).toBe(wa.passkey_public_key);
  });

  it("refuses every ceremony the vectors mark as bad", () => {
    const expected: Record<string, string> = {
      origin_differs: "bad_client_data",
      wrong_type: "bad_client_data",
      cross_origin: "bad_client_data",
      short_challenge: "bad_client_data",
      rp_id_foreign: "rp_id_mismatch",
      rp_id_suffix_trick: "rp_id_mismatch",
      other_device: "other_device",
      not_held: "not_held",
      insecure_origin: "insecure_origin",
    };
    expect(Object.keys(wa.refuse).sort()).toEqual(Object.keys(expected).sort());
    for (const [name, v] of Object.entries(wa.refuse) as [string, SignedRequest][]) {
      expect(checkRequest(v, brokerKey, LIVE)).toBeNull();
      expect([name, planCeremony(v.request, "dev_test", held)]).toEqual([name, expected[name]]);
    }
  });

  it("matches site ids the way browsers do", () => {
    expect(rpIdMatches("github.com", "https://github.com")).toBe(true);
    expect(rpIdMatches("github.com", "https://gist.github.com")).toBe(true);
    expect(rpIdMatches("hub.com", "https://github.com")).toBe(false);
    expect(rpIdMatches("gist.github.com", "https://github.com")).toBe(false);
    expect(rpIdMatches("", "https://github.com")).toBe(false);
  });

  it("never claims the key can be backed up, and keeps the counter at 0", () => {
    const data = authenticatorData("github.com", 0x05);
    expect(data.length).toBe(37);
    expect(data[32] & 0x08).toBe(0);
    expect(Array.from(data.subarray(33))).toEqual([0, 0, 0, 0]);
  });

  it("refuses to approve a ceremony without its result, and omits the field otherwise", () => {
    expect(() => buildDecision(wa.get.request, "dev_test", { verdict: "approve" }, LIVE)).toThrow(/passkey result/);
    const deny = buildDecision(wa.get.request, "dev_test", { verdict: "deny" }, LIVE);
    expect("webauthn" in deny).toBe(false);
  });

  it("signs a sign-in decision the broker accepts (device-webauthn-v1.json)", () => {
    const plan = planCeremony(wa.get.request, "dev_test", held);
    if (typeof plan === "string" || plan.op !== "get") throw new Error("refused");
    const signature = p256.sign(plan.message, PASSKEY_SK, { format: "der" });
    const decision = buildDecision(wa.get.request, "dev_test", { verdict: "approve" }, LIVE, undefined, getResult(plan, signature));
    const vector = {
      note: "Signed with fixed test keys.",
      device_public_key: publicKeyOf(DEVICE_SK),
      decision,
      sig: signObject(DEVICE_SK, decision),
    };
    const file = new URL("device-webauthn-v1.json", VECTORS);
    if (process.env.GEN_VECTORS === "1" || !existsSync(file)) writeFileSync(file, `${JSON.stringify(vector, null, 2)}\n`);
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual(vector);
    expect(verifyObject(vector.device_public_key, decision, vector.sig)).toBe(true);
  });
});
