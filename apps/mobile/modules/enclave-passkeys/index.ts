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
export const removeKey = (credentialId: string) => need().remove(credentialId);

/** True if `error` is the person cancelling Face ID rather than a failure. */
export function isCancelled(error: unknown): boolean {
  const e = error as { code?: string; message?: string } | null;
  return e?.code === "ERR_CANCELLED" || /cancel/i.test(e?.message ?? "");
}
