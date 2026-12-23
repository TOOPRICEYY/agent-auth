import { hasPhoneCode } from "../approvals/phoneCode";
import type { FillRequest, PageAsk } from "../protocol/types";

/**
 * A step of a sign-in as the page itself puts it: words, ways to choose from,
 * boxes to fill in, a number to match in another app. The screen draws what is
 * there, so a kind of second factor this app has never heard of still works.
 *
 * Every word in it was written by the web page. It is checked for size and
 * shape here, stripped of characters that could disguise it, and shown as the
 * page's words, never as this app's.
 */

export const LIMITS = {
  says: 3000,
  choices: 8,
  choiceSays: 1000,
  inputs: 8,
  parts: 8,
  label: 120,
  id: 16,
  kind: 24,
  show: 20,
  maxLength: 64,
};

const text = (v: unknown, max: number): v is string => typeof v === "string" && v.length <= max;
const id = (v: unknown): v is string => text(v, LIMITS.id) && v !== "";
const list = (v: unknown, max: number): v is Record<string, unknown>[] =>
  Array.isArray(v) && v.length <= max && v.every((e) => typeof e === "object" && e !== null);
const distinct = (entries: Record<string, unknown>[]): boolean => new Set(entries.map((e) => e.id)).size === entries.length;

export function askMakesSense({ ask, fields }: FillRequest): boolean {
  if (ask !== undefined) {
    if (typeof ask !== "object" || ask === null) return false;
    const { kind, says = "", choices = [], inputs = [], show = "" } = ask;
    if (!text(kind, LIMITS.kind) || !text(says, LIMITS.says) || !text(show, LIMITS.show)) return false;
    if (!list(choices, LIMITS.choices) || !distinct(choices)) return false;
    if (choices.some((c) => !id(c.id) || !text(c.label, LIMITS.label) || !text(c.says ?? "", LIMITS.choiceSays))) return false;
    if (!list(inputs, LIMITS.inputs) || !distinct(inputs)) return false;
    if (inputs.some((i) => !id(i.id) || !text(i.label, LIMITS.label) || !lengthOk(i.max_length))) return false;
  }
  if (fields !== undefined) {
    if (typeof fields !== "object" || fields === null || !list(fields.parts, LIMITS.parts)) return false;
    if (fields.parts.some((p) => !text(p.what, LIMITS.kind) || !text(p.label, LIMITS.label))) return false;
  }
  return true;
}

const lengthOk = (v: unknown): boolean =>
  v === undefined || (Number.isInteger(v) && (v as number) >= 1 && (v as number) <= LIMITS.maxLength);

// Controls, and the invisible characters that reverse or hide text.
const HIDDEN = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

/** The page's words, over as many lines as it used but with no long gaps to push things out of sight. */
export const pageText = (words: string | undefined): string =>
  (words ?? "")
    .replace(/\r\n?|[\u2028\u2029]/g, "\n")
    .replace(/\t/g, " ")
    .replace(HIDDEN, "")
    .replace(/[^\S\n]+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

/** The page's words where only one line belongs: a button, the name of a box. */
export const pageLine = (words: string | undefined): string => pageText(words).replace(/\n+/g, " ");

export const clip = (words: string, max: number): string => (words.length > max ? `${words.slice(0, max - 1).trimEnd()}…` : words);

/** True when this phone's screen shows more than an older app could, which its answer then says. */
export const newScreen = (request: FillRequest): boolean => request.ask !== undefined || request.fields !== undefined;

/** Whether this phone can work out what the page's one box wants, so that nothing need be typed. */
export const ownCodeFits = (request: FillRequest, deviceId: string): boolean =>
  hasPhoneCode(request, deviceId) && (request.ask === undefined || request.ask.inputs?.length === 1);

/** The box is for a code: a whole message may be pasted into it, and iPhone may offer the code. */
export const isCodeBox = (ask: PageAsk): boolean => ask.kind === "code" && ask.inputs?.length === 1 && ask.inputs[0].keyboard === "number";

export type Typed = Record<string, string>;

/** Every box is needed: one sent empty would be the site's error to explain, on a screen the person cannot see. */
export const allTyped = (ask: PageAsk, typed: Typed): boolean => (ask.inputs ?? []).every((i) => (typed[i.id] ?? "").trim() !== "");

export const answersOf = (ask: PageAsk, typed: Typed): { id: string; value: string }[] =>
  // Not trimmed when hidden from view: a space there may be part of it.
  (ask.inputs ?? []).map((i) => ({ id: i.id, value: i.secret ? (typed[i.id] ?? "") : (typed[i.id] ?? "").trim() }));

/** Whether `next` is what the page showed after `asked` was answered by picking one of its ways. */
export const continuesPick = (asked: FillRequest, next: FillRequest): boolean =>
  next.id !== asked.id &&
  next.broker_id === asked.broker_id &&
  next.origin === asked.origin &&
  next.account === asked.account &&
  next.created_at >= asked.created_at &&
  (next.ask !== undefined || next.texted === true || next.follows === true);
