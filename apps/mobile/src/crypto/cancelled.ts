/** True if `error` is the person cancelling Face ID (or the passcode sheet) rather than a failure. */
export function isCancelled(error: unknown): boolean {
  const e = error as { code?: string; message?: string } | null;
  return e?.code === "ERR_CANCELLED" || /cancel/i.test(e?.message ?? "");
}
