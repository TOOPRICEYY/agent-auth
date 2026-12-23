import { gcm } from "@noble/ciphers/aes.js";

import { codeKeyInfo, itemInfo } from "../crypto/sealed";
import { type TotpSeed, totpCode, usableSeed } from "../otp/totp";
import { b64uDecode } from "../protocol/base64url";
import type { ApprovalRequest, FillRequest, SealedCode } from "../protocol/types";
import type { Releaser } from "./decide";

/**
 * Authenticator codes this phone works out itself.
 *
 * The seed arrives with the request, sealed so that only a phone can open it,
 * and never leaves again: one approval sends one code. Its key is sealed under
 * a purpose of its own (`codeKeyInfo`), so a computer that attached it to a
 * request as an ordinary vault key, to have it released, would get nothing.
 */

/** The code takes a moment to reach the page. One about to run out would be refused there. */
const TRANSIT_S = 3;

type Asks = Pick<ApprovalRequest, "wants_otp" | "codes"> & Partial<Pick<FillRequest, "text_offer" | "texted">>;

function mine(request: Asks, deviceId: string): SealedCode[] {
  // A code the site texts is not one a seed can make.
  if (!request.wants_otp || request.text_offer || request.texted) return [];
  return (request.codes ?? []).filter((c) => c.device_id === deviceId);
}

export const hasPhoneCode = (request: Asks, deviceId: string): boolean => mine(request, deviceId).length > 0;

export class CodeUnreadable extends Error {
  constructor() {
    super("This phone could not open the authenticator code saved for this login. Type a code instead, or import it again.");
  }
}

/** Opened under the address and account on screen, so a request that shows one login cannot get another's code. */
export function phoneCode(
  request: Asks & Pick<ApprovalRequest, "origin" | "account"> & { login_origin?: string },
  deviceId: string,
  releaser: Releaser,
  nowS: number,
): string {
  const origin = request.login_origin ?? request.origin;
  for (const c of mine(request, deviceId)) {
    let key: Uint8Array | undefined;
    let plain: Uint8Array | undefined;
    try {
      key = releaser.open({ epk: c.epk, ct: c.ct }, codeKeyInfo(origin, request.account, c.item));
      const raw = b64uDecode(c.data);
      plain = gcm(key, raw.slice(0, 12), itemInfo(origin, request.account, c.item)).decrypt(raw.slice(12));
      const seed = JSON.parse(new TextDecoder().decode(plain)) as TotpSeed;
      if (usableSeed(seed)) return totpCode(seed, nowS + TRANSIT_S);
    } catch {
      // damaged, or not this login's: the next one, if there is one
    } finally {
      key?.fill(0);
      plain?.fill(0);
    }
  }
  throw new CodeUnreadable();
}
