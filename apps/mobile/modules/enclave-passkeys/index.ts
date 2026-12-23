import { requireOptionalNativeModule } from "expo-modules-core";

/**
 * Agent passkeys made and kept in this iPhone's Secure Enclave (enclave mode).
 *
 * The private keys are generated inside the Enclave and cannot be read out by
 * anyone, this app included. The app can only ask the Enclave to sign, and the
 * Enclave asks for Face ID (the fingerprint or face enrolled now) each time.
 *
 * Absent on Android, the web and in tests: callers check `available()`.
 */
interface Native {
  isAvailable(): boolean;
  /** Make a key for `credentialId` (base64url). Returns its public key, uncompressed point, base64url. */
  create(credentialId: string): Promise<string>;
  /** Sign `message` (base64url) with SHA-256 ECDSA after Face ID. Returns a DER signature, base64url. */
  sign(credentialId: string, message: string, reason: string): Promise<string>;
  /**
   * `sign`, and in the same Face ID the secure-store entry `item`. Rejects with
   * "one Face ID could not cover both" when the system will not share one.
   * Absent from an app built before it.
   */
  signReading?(credentialId: string, message: string, reason: string, item: string): Promise<{ signature: string; secret?: string }>;
  remove(credentialId: string): Promise<void>;
}

const native = requireOptionalNativeModule<Native>("EnclavePasskeys");

export function available(): boolean {
  return !!native && native.isAvailable();
}

function need(): Native {
  if (!native || !native.isAvailable()) throw new Error("This device has no Secure Enclave for passkeys.");
  return native;
}

export const createKey = (credentialId: string) => need().create(credentialId);
export const signWithKey = (credentialId: string, message: string, reason: string) =>
  need().sign(credentialId, message, reason);
/** Whether one Face ID can cover the passkey and the approver keys. */
export const canSignReading = (): boolean => available() && typeof native?.signReading === "function";
export const signReading = (credentialId: string, message: string, reason: string, item: string) => {
  const module = need();
  if (!module.signReading) throw new Error("This build asks for Face ID separately.");
  return module.signReading(credentialId, message, reason, item);
};
export const removeKey = (credentialId: string) => need().remove(credentialId);

export { isCancelled } from "@/crypto/cancelled";
