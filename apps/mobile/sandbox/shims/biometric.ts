// Face ID, as the sandbox plays it: every prompt is recorded, and the next
// ones can be set to be cancelled.

export interface Prompt {
  at: number;
  text: string;
  outcome: "passed" | "cancelled";
}

export const prompts: Prompt[] = [];
let cancelNext = 0;

export function cancelNextPrompts(n: number): void {
  cancelNext = n;
}

export async function biometric(text: string): Promise<void> {
  const outcome = cancelNext > 0 ? "cancelled" : "passed";
  if (cancelNext > 0) cancelNext -= 1;
  prompts.push({ at: Date.now(), text, outcome });
  // A real prompt takes a moment; concurrent callers must not all slip in at once.
  await new Promise((r) => setTimeout(r, 20));
  if (outcome === "cancelled") throw new Error("User canceled the authentication");
}
