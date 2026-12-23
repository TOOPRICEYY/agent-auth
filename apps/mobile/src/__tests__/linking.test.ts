import { describe, expect, it } from "vitest";

import { screenForLink } from "../linking";

describe("links from outside the app", () => {
  it("opens the request a push names, and only by a plain id", () => {
    expect(screenForLink("agentauth://approval/req_AbC-1")).toBe("/approval/req_AbC-1");
    expect(screenForLink("agentauth://approval/../settings")).toBe("/");
    expect(screenForLink("agentauth://approval/")).toBe("/");
  });

  it("hands a pairing code to the pairing screen, which asks before using it", () => {
    expect(screenForLink("agentauth://pair#eyJ2IjoyfQ")).toBe("/pair?code=eyJ2IjoyfQ");
    expect(screenForLink("agentauth://pair#a&mode=browser")).toBe("/pair");
  });

  it("never takes a browser's or a device's code from a link", () => {
    expect(screenForLink("agentauth://browser#eyJ2IjoxfQ")).toBe("/pair?mode=browser");
    expect(screenForLink("agentauth://device#eyJ2IjoxfQ")).toBe("/");
  });

  it("cannot be used to reach other screens", () => {
    expect(screenForLink("agentauth://settings")).toBe("/");
    expect(screenForLink("agentauth://computer/brk_1/security")).toBe("/");
    expect(screenForLink("https://evil.example/settings")).toBe("/");
  });

  it("leaves the app's own paths alone", () => {
    expect(screenForLink("/")).toBe("/");
    expect(screenForLink("")).toBe("");
  });
});
