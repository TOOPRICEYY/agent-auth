/**
 * Text that a computer sent, made fit to show: one short line, or null if it
 * could pass for a setup code or a command to type as root.
 *
 * Whoever controls agent-auth on a computer chooses these words. The code for
 * setting up updates decides which phone may install software there, and it
 * has to be the one this phone works out itself (docs/UPDATES.md). The
 * installer ignores what stands between a code's letters, so that is allowed for.
 */
export function plain(text: unknown, max = 300): string | null {
  const line = (typeof text === "string" ? text : "").normalize("NFKC").replace(/[\p{C}\p{Z}\s]+/gu, " ").trim().slice(0, max);
  if (/\bsudo\b|--updates|\.sh\b/i.test(line)) return null;
  if (/(^|[^a-z0-9])[a-z2-7]{4}([^a-z0-9]+[a-z2-7]{4}){3}(?![a-z0-9])/i.test(line) || /(^|[^a-z0-9])[a-z2-7]{16}(?![a-z0-9])/i.test(line)) return null;
  // In capitals, whatever the groups.
  const runs = line.match(/(?<![A-Za-z0-9])[A-Z2-7]+(?:[^A-Za-z0-9]+[A-Z2-7]+)*(?![A-Za-z0-9])/g) ?? [];
  return runs.some((run) => run.replace(/[^A-Z2-7]/g, "").length >= 16) ? null : line;
}
