import { sha256 } from "@noble/hashes/sha2.js";

import { b64uEncode, utf8 } from "./base64url";

/**
 * Canonical bytes for signing. Twin of approvals/canonical.py.
 *
 * Restricted JCS (RFC 8785): sorted keys, no whitespace, and only strings,
 * integers, booleans, null, arrays and objects. Floats are rejected so the two
 * languages never have to agree on how to print one.
 */
export function canonicalString(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(value)) throw new Error("only safe integers may be signed");
      return String(value);
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalString).join(",")}]`;
      const entries = Object.entries(value as Record<string, unknown>);
      for (const [key, v] of entries) {
        if (!/^[\x20-\x7e]*$/.test(key)) throw new Error("signed object keys must be ASCII");
        if (v === undefined) throw new Error(`"${key}" is undefined; use null or omit the key`);
      }
      entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalString(v)}`).join(",")}}`;
    }
    default:
      throw new Error(`cannot sign a ${typeof value}`);
  }
}

export const canonicalBytes = (value: unknown): Uint8Array => utf8(canonicalString(value));

export const sha256B64u = (bytes: Uint8Array): string => b64uEncode(sha256(bytes));
