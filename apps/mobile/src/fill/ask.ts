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

// Counted in characters, as the computer does: an emoji is one, though two units here.
const text = (v: unknown, max: number): v is string => typeof v === "string" && (v.length <= max || [...v].length <= max);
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

// Controls, and characters that reverse text, hide it or draw nothing.
const HIDDEN =
  /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\u{e0000}-\u{e0fff}]/gu;

/** The page's words, over as many lines as it used but with no long gaps to push things out of sight. */
export const pageText = (words: string | undefined): string =>
  (words ?? "")
    .replace(/\r\n?|[\u2028\u2029]/g, "\n")
    .replace(/[\t\u2800]/g, " ")
    .replace(HIDDEN, "")
    .replace(/[^\S\n]+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

/**
 * Words from outside where only one line belongs, to be put in quotation
 * marks: a button, the name of a box, the agent's reason. Its own marks are
 * made single, so that it cannot close the quotation and go on in this app's voice.
 */
export const pageLine = (words: string | undefined): string =>
  pageText(words)
    .replace(/\n+/g, " ")
    .replace(/["\u201c-\u201f\u02ba\u02dd\u02ee\u05f4\u2033\u2034\u2036\u2037\u275d\u275e\u3003\u301d-\u301f\uff02\u00ab\u00bb]/g, "'")
    .replace(/['\u2018-\u201b\u02b9\u02bb-\u02bd\u05f3\u2032\u2035`\u00b4]{2,}/g, "'");

export const clip = (words: string, max: number): string => (words.length > max ? `${words.slice(0, max - 1).trimEnd()}…` : words);

/** True when this phone's screen shows more than an older app could, which its answer then says. */
export const newScreen = (request: FillRequest): boolean => request.ask !== undefined || request.fields !== undefined;

/** Whether this phone can work out what the page's one box wants, so that nothing need be typed. */
export const ownCodeFits = (request: FillRequest, deviceId: string): boolean =>
  hasPhoneCode(request, deviceId) && (request.ask === undefined || (request.ask.kind === "code" && request.ask.inputs?.length === 1));

/** The page waits for something done in another app: nothing to pick or type, so nothing of the login is sent either. */
export const waitsElsewhere = (request: FillRequest): boolean => !!request.ask && !request.ask.inputs?.length && !request.ask.choices?.length;

/** A number to match, as sites show them: digits, or a letter or two with them. Anything else is just the page's words. */
export const isMatchNumber = (show: string): boolean => /^(?=.*\d)(?!(?:\d*[A-Z]){3})[\dA-Z]{1,8}$/.test(show.replace(/[ -]/g, ""));

/** The box is for a code: a whole message may be pasted into it, and iPhone may offer the code. */
export const isCodeBox = (ask: PageAsk): boolean => ask.kind === "code" && ask.inputs?.length === 1 && ask.inputs[0].keyboard === "number" && (ask.inputs[0].max_length ?? 10) <= 10;

// Only ever adds a warning. English words, and a page can avoid them, so the screen never says that anything is safe.
const CHANGES = /\b(turn(ing)? off|disabl\w*|deactivat\w*|remov\w*|delet\w*|reset\w*|stop asking|don['\u2019]?t ask|trust(ed)? (this|device)|remember this)\b/i;
const PRIVATE = /\bpass ?code\b|\b(card|atm|debit|bank)\b.{0,12}\bpin\b|\bsocial security\b|\bssn\b|\bcvv2?\b|\bcvc\b|\bcard number\b|\b(recovery|seed) phrase\b/i;

/** The way reads like a change to the account rather than a way to sign in. */
export const soundsLikeChange = (choice: { label: string; says?: string }): boolean => CHANGES.test(pageLine(choice.label));

/** The page names something in its boxes that a sign-in seldom needs and thieves often want. */
export const asksPrivate = (ask: PageAsk): boolean => (ask.inputs ?? []).some((i) => PRIVATE.test(pageLine(i.label)));

export type Typed = Record<string, string>;

/** Read by a name that came from outside, which could be one every object has ("constructor"). */
export const own = <T>(from: Record<string, T>, name: string): T | undefined => (Object.prototype.hasOwnProperty.call(from, name) ? from[name] : undefined);

/** Every box is needed: one sent empty would be the site's error to explain, on a screen the person cannot see. */
export const allTyped = (ask: PageAsk, typed: Typed): boolean => (ask.inputs ?? []).every((i) => (own(typed, i.id) ?? "").trim() !== "");

export const answersOf = (ask: PageAsk, typed: Typed): { id: string; value: string }[] =>
  // Not trimmed when hidden from view: a space there may be part of it.
  (ask.inputs ?? []).map((i) => ({ id: i.id, value: i.secret ? (own(typed, i.id) ?? "") : (own(typed, i.id) ?? "").trim() }));

export type SignIn = Pick<FillRequest, "id" | "broker_id" | "origin" | "login_origin" | "account" | "created_at">;

/**
 * Whether `next` carries on the sign-in that `asked` was a step of, after a
 * pick or "text me". The page may have moved to another address of the site,
 * so what has to be the same is the login: who it is for and where it is saved.
 */
export const carriesOn = (asked: SignIn, next: FillRequest): boolean =>
  next.id !== asked.id &&
  next.broker_id === asked.broker_id &&
  (next.login_origin ?? next.origin) === (asked.login_origin ?? asked.origin) &&
  next.account === asked.account &&
  next.created_at >= asked.created_at &&
  (next.ask !== undefined || next.text_offer !== undefined || next.texted === true || next.follows === true);
