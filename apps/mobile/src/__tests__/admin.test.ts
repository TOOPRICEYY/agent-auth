import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { AdminResultError, buildCall, openResult, openWith, signCall } from "../admin/protocol";
import { publicKeyOf, verifyObject } from "../crypto/p256";
import { adminCallInfo, adminSecretInfo, openBox } from "../crypto/sealed";
import { b64uDecode } from "../protocol/base64url";

const VECTORS = new URL("../../../../protocol/testvectors/", import.meta.url);
const v = JSON.parse(readFileSync(new URL("broker-admin-v1.json", VECTORS), "utf8"));
const expect_ = { brokerId: v.broker_id, brokerPublicKey: v.broker_public_key, callId: v.call_id };
const replyOpen = openWith(b64uDecode(v.reply_secret));

// Fixed, public test keys (the same device key as protocol.test.ts). Never use them for anything else.
const DEVICE_SK = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const READ_SK = Uint8Array.from({ length: 32 }, (_, i) => i + 41);
const REPLY_SK = Uint8Array.from({ length: 32 }, (_, i) => i + 81);
const NOW = 1_800_000_000;

function counter(): (n: number) => Uint8Array {
  let next = 7;
  return (n) => Uint8Array.from({ length: n }, () => next++ & 0xff);
}

describe("admin results", () => {
  it("opens a result the broker signed for this call", () => {
    expect(openResult(v.result, expect_, replyOpen)).toEqual(v.body);
  });

  it.each(Object.keys(v.refuse))("refuses %s", (name) => {
    expect(() => openResult(v.refuse[name], expect_, replyOpen)).toThrow(AdminResultError);
  });

  it("refuses a tampered result", () => {
    const tampered = structuredClone(v.result);
    tampered.result.issued_at += 1;
    expect(() => openResult(tampered, expect_, replyOpen)).toThrow(AdminResultError);
  });
});

describe("admin calls", () => {
  const base = { brokerId: "brk_test", deviceId: "dev_test", nowS: NOW, transportKey: v.transport_public_key };

  it("sends session.open in the clear and nothing else", () => {
    const open = buildCall({ ...base, op: "session.open", args: { read_key: publicKeyOf(READ_SK), ttl_s: 600 }, replyKey: publicKeyOf(REPLY_SK), random: counter() });
    expect(open.op).toBe("session.open");
    expect(open.payload).toBeUndefined();
    const write = buildCall({ ...base, op: "devices.rename", args: { device_id: "dev_test", name: "x" }, replyKey: publicKeyOf(REPLY_SK), random: counter() });
    expect(write.op).toBeUndefined();
    expect(write.args).toBeUndefined();
    const inner = openBox(b64uDecode(v.transport_secret), write.payload!, adminCallInfo(write.id));
    expect(JSON.parse(new TextDecoder().decode(inner))).toEqual({ op: "devices.rename", args: { device_id: "dev_test", name: "x" } });
    expect(() => buildCall({ ...base, transportKey: undefined, op: "devices.list", replyKey: publicKeyOf(REPLY_SK), random: counter() })).toThrow();
  });

  it("seals a carried secret on its own, for this call and field only", () => {
    // Same context bytes as the broker (protocol/testvectors/admin-v1.json, from sealed.py).
    const py = JSON.parse(readFileSync(new URL("admin-v1.json", VECTORS), "utf8"));
    expect(new TextDecoder().decode(adminSecretInfo("callAAAAAAAAAAAAAAAAAA", "login"))).toBe(py.secret_info);

    const login = new TextEncoder().encode('{"password":"correct horse","username":"gabe"}');
    const put = buildCall({ ...base, op: "vault.put", args: { origin: "https://github.com" }, secrets: { login }, replyKey: publicKeyOf(REPLY_SK), random: counter() });
    const transport = b64uDecode(v.transport_secret);
    const inner = JSON.parse(new TextDecoder().decode(openBox(transport, put.payload!, adminCallInfo(put.id))));
    expect(inner.args.origin).toBe("https://github.com");
    expect(JSON.stringify(inner)).not.toContain("correct horse");
    expect(openBox(transport, inner.args.login, adminSecretInfo(put.id, "login"))).toEqual(login);
    expect(() => openBox(transport, inner.args.login, adminSecretInfo(put.id, "totp"))).toThrow();
    expect(() => buildCall({ ...base, op: "session.open", secrets: { login }, replyKey: publicKeyOf(REPLY_SK), random: counter() })).toThrow();
  });

  it("writes the device-admin vector the broker checks", () => {
    const random = counter();
    const open = signCall(
      DEVICE_SK,
      buildCall({ ...base, op: "session.open", args: { read_key: publicKeyOf(READ_SK), ttl_s: 600 }, replyKey: publicKeyOf(REPLY_SK), random }),
    );
    const read = signCall(
      READ_SK,
      buildCall({ ...base, op: "devices.list", session: "SESSION", replyKey: publicKeyOf(READ_SK), random }),
    );
    const write = signCall(
      DEVICE_SK,
      buildCall({ ...base, op: "devices.rename", args: { device_id: "dev_test", name: "work – “Gabriel”" }, replyKey: publicKeyOf(REPLY_SK), random }),
    );
    const vector = {
      note: "Written by apps/mobile admin.test.ts with GEN_VECTORS=1; checked by tests/test_admin_vectors.py. Fixed, public test keys.",
      device_public_key: publicKeyOf(DEVICE_SK),
      read_public_key: publicKeyOf(READ_SK),
      read_secret: Buffer.from(READ_SK).toString("base64url"),
      reply_secret: Buffer.from(REPLY_SK).toString("base64url"),
      now: NOW,
      session_open: open,
      read,
      write,
    };
    for (const c of [open, write]) expect(verifyObject(publicKeyOf(DEVICE_SK), c.call, c.sig)).toBe(true);
    const path = new URL("device-admin-v1.json", VECTORS);
    if (process.env.GEN_VECTORS === "1" || !existsSync(path)) {
      writeFileSync(path, JSON.stringify(vector, null, 2) + "\n");
    } else {
      // Sealing uses the counter, signatures are deterministic (RFC 6979): the file must match exactly.
      expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(vector);
    }
  });
});
