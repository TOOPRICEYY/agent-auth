import { describe, expect, it } from "vitest";

import { lacksKeys } from "../approvals/decide";

const key = (item: string, device_id: string) => ({ item, device_id, epk: "e", ct: "c" });

describe("whether this phone can release what a login needs", () => {
  it("needs every item, not just one", () => {
    const keys = [key("login", "me"), key("totp", "me"), key("login", "other"), key("totp", "other")];
    expect(lacksKeys({ keys }, "me")).toBe(false);
    expect(lacksKeys({ keys: keys.slice(1) }, "me")).toBe(true);
    expect(lacksKeys({ keys }, "new phone")).toBe(true);
  });

  it("has nothing to lack when no saved secret is involved", () => {
    expect(lacksKeys({ keys: [] }, "me")).toBe(false);
  });
});
