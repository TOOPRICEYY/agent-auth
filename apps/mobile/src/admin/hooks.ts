import { useFocusEffect } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { type Pairing, loadPairings } from "@/storage/pairingStore";

import { isCancelled } from "@/crypto/cancelled";
import { AdminClient, AdminRefused, AdminUnavailable, NeedsUnlock, type WriteArgs } from "./client";

/** The paired computer a control-centre screen is about, and a client for it. */
export function useComputer(brokerId: string | undefined): { pairing?: Pairing; client?: AdminClient; missing: boolean } {
  const [pairing, setPairing] = useState<Pairing | null | undefined>(undefined);
  useEffect(() => {
    void loadPairings().then((all) => setPairing(all.find((p) => p.brokerId === brokerId) ?? null));
  }, [brokerId]);
  const client = useMemo(() => (pairing ? new AdminClient(pairing) : undefined), [pairing]);
  return { pairing: pairing ?? undefined, client, missing: pairing === null };
}

/**
 * False only when the computer has said this phone is not its first approver.
 * Loosening a rule is then refused there, so the screens do not offer it.
 */
export const mayLoosen = (client: AdminClient | undefined): boolean =>
  !client || AdminClient.ownerOf(client.pairing.brokerId) !== false;

export const OWNER_ONLY = "Only the first phone or Mac paired with this computer can loosen its rules.";

/** What to tell the person when a call fails. Never shows raw envelopes or op names. */
export function explain(e: unknown): string {
  if (e instanceof AdminRefused) {
    if (e.code === "unknown_op") return "This computer's agent-auth is older than this app. Update it there to use this.";
    if (e.code === "unknown_device") return "This computer no longer trusts this phone. Pair again.";
    if (e.code === "not_confirmed") {
      return "This phone is paired but is not an approver yet. On a phone or Mac that already approves, open this computer, then Devices, and confirm this phone.";
    }
    if (e.code === "owner_only") return OWNER_ONLY;
    if (e.code === "too_large") return "There is too much to send through the relay at once. Search for what you need, or update agent-auth on the computer.";
    if (e.code === "expired") {
      return /clock/.test(e.message)
        ? "This phone's clock and the computer's disagree by more than two minutes."
        : "That took too long to confirm. Try again.";
    }
    return e.message.charAt(0).toUpperCase() + e.message.slice(1);
  }
  if (e instanceof AdminUnavailable || e instanceof NeedsUnlock) return e.message;
  if (isCancelled(e) || (e instanceof Error && /authentication/i.test(e.message))) return "Face ID was cancelled. Nothing was changed.";
  return "Could not reach the computer. Pull down to try again.";
}

// What each computer last answered, per read. A screen shows this at once and
// refreshes behind it, instead of starting blank on every visit. In memory
// only, like the read session it came through.
const answers = new Map<string, unknown>();
const cacheKey = (client: AdminClient, op: string, args: string) => `${client.pairing.brokerId}\n${op}\n${args}`;

/** Every answer still remembered for one read on one computer, with the arguments it was asked with. */
export function remembered<T>(brokerId: string, op: string): { args: Record<string, unknown>; answer: T }[] {
  const start = `${brokerId}\n${op}\n`;
  return [...answers]
    .filter(([key]) => key.startsWith(start))
    .map(([key, answer]) => ({ args: JSON.parse(key.slice(start.length)) as Record<string, unknown>, answer: answer as T }));
}

/** Drop what is remembered about one computer (after unpairing it). */
export function forgetAnswers(brokerId: string): void {
  for (const key of answers.keys()) if (key.startsWith(`${brokerId}\n`)) answers.delete(key);
}

/** Run a read op when the screen is focused; `reload` runs it again. */
export function useRead<T>(client: AdminClient | undefined, op: string, args?: Record<string, unknown>, enabled = true) {
  const key = JSON.stringify(args ?? {});
  const slot = client ? cacheKey(client, op, key) : "";
  const [data, setDataState] = useState<T | undefined>(() => (slot ? (answers.get(slot) as T | undefined) : undefined));
  const [error, setError] = useState<string | null>(null);
  // The computer's own word for a refusal, for a screen that has more to offer than the text.
  const [code, setCode] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const latest = useRef(0);

  // A different computer: show what is remembered for it, or nothing. The same
  // read with other arguments (a search being typed): keep what is on screen
  // until the new answer arrives, so the list does not blink empty.
  const about = client ? `${client.pairing.brokerId}\n${op}` : "";
  const shown = useRef(about);
  useEffect(() => {
    const known = slot ? (answers.get(slot) as T | undefined) : undefined;
    if (known !== undefined || shown.current !== about) setDataState(known);
    shown.current = about;
  }, [slot, about]);

  const setData = useCallback(
    (next: T | undefined) => {
      if (slot && next !== undefined) answers.set(slot, next);
      setDataState(next);
    },
    [slot],
  );

  // `reload()` is for something the person did (pull to refresh); it may ask for Face ID.
  // A screen appearing calls it with false, which never re-asks after a cancel.
  const reload = useCallback(
    async (interactive: boolean = true) => {
      if (!client || !enabled) return;
      const mine = ++latest.current;
      setLoading(true);
      try {
        const next = await client.read<T>(op, JSON.parse(key), interactive);
        if (mine !== latest.current) return;
        answers.set(cacheKey(client, op, key), next);
        setDataState(next);
        setError(null);
        setCode(null);
      } catch (e) {
        if (mine !== latest.current) return;
        setError(explain(e));
        setCode(e instanceof AdminRefused ? e.code : null);
      } finally {
        if (mine === latest.current) setLoading(false);
      }
    },
    [client, op, key, enabled],
  );
  useFocusEffect(
    useCallback(() => {
      void reload(false);
    }, [reload]),
  );
  return { data, error, code, loading, reload, setData };
}

/**
 * Changes from a screen: one at a time, with a busy flag for the controls, the
 * failure in words, and a line saying what was done.
 */
export function useWrite(client: AdminClient | undefined) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const running = useRef(false);

  /** Returns the computer's answer, or undefined if the change was not made (the reason is in `error`). */
  const run = useCallback(
    async <T = Record<string, unknown>>(
      prompt: string,
      op: string,
      args: WriteArgs = {},
      options: { secrets?: Record<string, Uint8Array>; done?: string | ((out: T) => string); explain?: (e: unknown) => string | undefined } = {},
    ): Promise<T | undefined> => {
      if (!client || running.current) return undefined;
      running.current = true;
      setBusy(true);
      setError(null);
      setDone(null);
      try {
        const out = await client.write<T>(prompt, op, args, options.secrets);
        if (options.done) setDone(typeof options.done === "function" ? options.done(out) : options.done);
        return out;
      } catch (e) {
        setError(options.explain?.(e) ?? explain(e));
        return undefined;
      } finally {
        running.current = false;
        setBusy(false);
      }
    },
    [client],
  );

  return { run, busy, error, done, setError, setDone };
}
