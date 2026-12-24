import { expect, it } from "vitest";

import { filledAtOnce } from "../otp/capture";

it("tells a code that came whole from one being typed", () => {
  expect(filledAtOnce("", "482913")).toBe(true);
  expect(filledAtOnce("48", "482913")).toBe(true); // the suggestion taken after two digits
  expect(filledAtOnce("111111", "482913")).toBe(true); // over a code that was not taken
  let typed = "";
  for (const digit of "482913") {
    expect(filledAtOnce(typed, typed + digit)).toBe(false);
    typed += digit;
  }
  expect(filledAtOnce("4829137", "482913")).toBe(false); // one taken back
  expect(filledAtOnce("482913", "482913")).toBe(false);
  expect(filledAtOnce("482913", "")).toBe(false);
  expect(filledAtOnce("", "12")).toBe(false);
});
