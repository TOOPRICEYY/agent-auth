import { useFocusEffect } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";

import { type Pairing, loadPairings } from "@/storage/pairingStore";

import { AdminClient, AdminRefused, AdminUnavailable, NeedsUnlock } from "./client";

/** The paired computer a control-centre screen is about, and a client for it. */
export function useComputer(brokerId: string | undefined): { pairing?: Pairing; client?: AdminClient; missing: boolean } {
  const [pairing, setPairing] = useState<Pairing | null | undefined>(undefined);
  useEffect(() => {
    void loadPairings().then((all) => setPairing(all.find((p) => p.brokerId === brokerId) ?? null));
  }, [brokerId]);
  const client = useMemo(() => (pairing ? new AdminClient(pairing) : undefined), [pairing]);
  return { pairing: pairing ?? undefined, client, missing: pairing === null };
}

/** What to tell the person when a call fails. Never shows raw envelopes. */
export function explain(e: unknown): string {
  if (e instanceof AdminRefused) {
    if (e.code === "unknown_op") return "This computer's agent-auth is older than this app. Update it there to use this screen.";
    if (e.code === "unknown_device") return "This computer no longer trusts this phone. Pair again.";
    if (e.code === "expired") return "This phone's clock and the computer's disagree by more than two minutes.";
    return e.message;
  }
  if (e instanceof AdminUnavailable || e instanceof NeedsUnlock) return e.message;
  if (e instanceof Error && /cancel|authentication/i.test(e.message)) return "Face ID was cancelled.";
  const why = e instanceof Error && e.message ? ` (${e.message})` : "";
  return `Could not reach the computer${why}. Pull down to try again.`;
}

/** Run a read op when the screen is focused; `reload` runs it again. */
export function useRead<T>(client: AdminClient | undefined, op: string, args?: Record<string, unknown>) {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const key = JSON.stringify(args ?? {});
  // `reload()` is for something the person did (pull to refresh); it may ask for Face ID.
  // A screen appearing calls it with false, which never re-asks after a cancel or failure.
  const reload = useCallback(async (interactive: boolean = true) => {
    if (!client) return;
    setLoading(true);
    try {
      setData(await client.read<T>(op, JSON.parse(key), interactive));
      setError(null);
    } catch (e) {
      setError(explain(e));
    } finally {
      setLoading(false);
    }
  }, [client, op, key]);
  useFocusEffect(
    useCallback(() => {
      void reload(false);
    }, [reload]),
  );
  return { data, error, loading, reload, setData };
}
