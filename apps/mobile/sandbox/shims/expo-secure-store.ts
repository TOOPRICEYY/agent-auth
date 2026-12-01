// Stand-in for expo-secure-store in the virtual phone (sandbox/README.md).
//
// Values live in one JSON file. A read with `requireAuthentication` is where
// the real phone asks for Face ID, so each one is counted and logged with its
// prompt, and can be made to fail as a cancelled Face ID does. The sandbox
// asserts on these counts: one prompt per approval, one per admin browse.
import { existsSync, readFileSync, writeFileSync } from "node:fs";

import { biometric } from "./biometric";

const FILE = process.env.PHONE_STATE ? `${process.env.PHONE_STATE}/securestore.json` : "";
let memory: Record<string, string> = FILE && existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : {};

function persist() {
  if (FILE) writeFileSync(FILE, JSON.stringify(memory), { mode: 0o600 });
}

export const WHEN_PASSCODE_SET_THIS_DEVICE_ONLY = 6;
export const WHEN_UNLOCKED_THIS_DEVICE_ONLY = 5;

interface Options {
  requireAuthentication?: boolean;
  authenticationPrompt?: string;
  keychainAccessible?: number;
}

export async function getItemAsync(key: string, options: Options = {}): Promise<string | null> {
  if (options.requireAuthentication) await biometric(options.authenticationPrompt ?? "");
  return memory[key] ?? null;
}

export async function setItemAsync(key: string, value: string, _options: Options = {}): Promise<void> {
  memory[key] = value;
  persist();
}

export async function deleteItemAsync(key: string, _options: Options = {}): Promise<void> {
  delete memory[key];
  persist();
}

/** Sandbox only: forget everything, as deleting the app does. */
export function wipe(): void {
  memory = {};
  persist();
}
