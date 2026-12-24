import { hostName, sameSite } from "../protocol/site";

/**
 * Getting an SMS or email code into the approval screen with the least typing.
 *
 * STUB: today the user types or pastes the code. What each platform allows:
 *
 *  - iOS: apps cannot read SMS. Setting `textContentType="oneTimeCode"` and
 *    `autoComplete="sms-otp"` on the input (done in src/ui/request.tsx)
 *    makes the keyboard offer the code from Messages as a one-tap suggestion.
 *    Not for a text tied to a website ("@ebay.com #123456" at its end): iOS
 *    offers that code only on that website and in its own app. So the whole
 *    message can be pasted, and the code is picked out of it here.
 *  - Android: the SMS User Consent API shows a system sheet for the single
 *    matching message and returns its text after one tap, with no SMS
 *    permission. Needs a small native module; `startSmsConsent` is its shape.
 */

// The last line of a text tied to a website. A box of one line takes a pasted message in with its line breaks gone.
const TIED = /(?:^|\s)@([a-z0-9.-]+\.[a-z0-9-]+)\S* #(\d{4,10})\b/i;

/**
 * The website a message ties its code to, when that is not the one asking.
 * A page that wants a code of another site is how codes are stolen. Two
 * addresses of the same owner's domain count as one site.
 */
export function codeOfAnother(message: string, origins: string[]): string | null {
  const domain = message.match(TIED)?.[1].toLowerCase();
  if (!domain) return null;
  return origins.some((o) => sameSite(hostName(o), domain)) ? null : domain;
}

/** Pull the code out of a message like "Your code is 482913". */
export function extractCode(message: string): string | null {
  const tied = message.match(TIED);
  if (tied) return tied[2];
  const match = message.match(/(?<!\d)(\d{4,8})(?!\d)/);
  return match ? match[1] : null;
}

/** What the code field holds after typing or pasting: digits as typed, or the code found in a pasted message. */
export function codeFrom(input: string): string {
  const typed = input.replace(/[\s-]/g, "");
  const digits = /^\d*$/.test(typed) ? typed : (extractCode(input) ?? input.replace(/\D/g, ""));
  return digits.slice(0, 10);
}

/**
 * Nothing but a code, or a message that ties its code to a site. From any other
 * message the code is a guess (it can hold an order or card number), which the
 * person has to see before it goes anywhere.
 */
export const isPlainCode = (input: string): boolean => /^[\d\s-]+$/.test(input) || TIED.test(input);

/**
 * Whether a whole code arrived in one go: from the keyboard's suggestion or a
 * paste, which JavaScript cannot tell apart. Typing adds one digit at a time,
 * and someone who types may still be correcting it.
 */
export function filledAtOnce(before: string, after: string): boolean {
  if (!/^\d{4,10}$/.test(after)) return false;
  let same = 0;
  while (same < before.length && before[same] === after[same]) same += 1;
  return after.length - same >= 4;
}

export async function startSmsConsent(): Promise<string | null> {
  return null; // not implemented: see the note above
}
