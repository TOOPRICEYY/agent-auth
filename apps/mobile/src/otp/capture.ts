/**
 * Getting an SMS or email code into the approval screen with the least typing.
 *
 * STUB: today the user types or pastes the code. What each platform allows:
 *
 *  - iOS: apps cannot read SMS. Setting `textContentType="oneTimeCode"` and
 *    `autoComplete="sms-otp"` on the input (done in app/approval/[id].tsx)
 *    makes the keyboard offer the code from Messages as a one-tap suggestion.
 *    That is as good as iOS gets.
 *  - Android: the SMS User Consent API shows a system sheet for the single
 *    matching message and returns its text after one tap, with no SMS
 *    permission. Needs a small native module; `startSmsConsent` is its shape.
 */

/** Pull the code out of a message like "Your code is 482913". */
export function extractCode(message: string): string | null {
  const match = message.match(/(?<!\d)(\d{4,8})(?!\d)/);
  return match ? match[1] : null;
}

export async function startSmsConsent(): Promise<string | null> {
  return null; // not implemented: see the note above
}
