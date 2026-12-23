import { requireOptionalNativeModule } from "expo-modules-core";

import type { ExportedData } from "@/import/export";

/**
 * Receives logins from another password manager on this iPhone.
 *
 * In Bitwarden, 1Password or Apple Passwords the person picks Export and then
 * agent-auth. iOS checks it is them, opens this app and hands over a one-use
 * token; `receive` trades it for the logins. Nothing is written to a file on
 * the way. Needs iOS 26. Absent on Android, the web and in tests.
 */
interface Native {
  isAvailable(): boolean;
  /** An export has arrived and has not been read yet. */
  isPending(): boolean;
  receive(): Promise<string>;
  addListener(event: "onExport", listener: () => void): { remove(): void };
}

const native = requireOptionalNativeModule<Native>("CredentialExchange");

export const available = (): boolean => !!native && native.isAvailable();
export const isPending = (): boolean => !!native && native.isPending();

/** The logins of the export that just arrived. Each export can be read once. */
export async function receive(): Promise<ExportedData> {
  if (!native) throw new Error("This device cannot receive an export.");
  return JSON.parse(await native.receive()) as ExportedData;
}

export function onExport(listener: () => void): () => void {
  const sub = native?.addListener("onExport", listener);
  return () => sub?.remove();
}
