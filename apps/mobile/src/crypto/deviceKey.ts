import * as Crypto from "expo-crypto";
import * as SecureStore from "expo-secure-store";

import { b64uDecode, b64uEncode } from "@/protocol/base64url";

import { isValidSecretKey, publicKeyOf, signObject } from "./p256";
import { type SealedBox, openBox } from "./sealed";

/** The device keys while unlocked. Lives only inside one `unlock` call. */
export interface UnlockedKey {
  sign(obj: unknown): string;
  /** Open a box sealed to this phone's encryption key. */
  open(box: SealedBox, info: Uint8Array): Uint8Array;
}

/**
 * The keys that make this phone an approver.
 *
 * Two keys, because they do different jobs and one key should do one job: the
 * signing key says "yes" (ECDSA), the encryption key opens vault keys sealed to
 * this phone (ECDH). Using a single key for both would let a flaw in one
 * protocol be turned against the other.
 *
 * `unlock` is the only way to use them, on purpose: callers never hold key
 * material, so the implementation behind it can change without touching the
 * rest of the app.
 */
export interface DeviceKey {
  publicKey(): Promise<string>;
  encPublicKey(): Promise<string>;
  /**
   * Prompts for biometrics once, runs `use`, then wipes the keys. Rejects if the user cancels.
   * `read` fetches the stored entry in place of the prompt here, for a caller
   * whose own Face ID covers it too (passkeys/enclave.ts).
   */
  unlock<T>(prompt: string, use: (key: UnlockedKey) => T, read?: (item: string) => Promise<string | null>): Promise<T>;
  destroy(): Promise<void>;
}

const SECRET = "agentauth.device.sk";
const PUBLIC = "agentauth.device.pk";
const ENC_PUBLIC = "agentauth.device.enc.pk";

function newSecret(): Uint8Array {
  let secret = Crypto.getRandomBytes(32);
  while (!isValidSecretKey(secret)) secret = Crypto.getRandomBytes(32);
  return secret;
}

/**
 * Software key held in the Keychain / Android Keystore-encrypted storage, read
 * only after a biometric check.
 *
 * LIMIT, and the first thing to replace: the private keys are briefly in JS
 * memory while in use. The intended implementation generates non-exportable
 * P-256 keys inside the Secure Enclave (iOS) or StrongBox/TEE (Android) and
 * asks the hardware to sign and to do the ECDH, so the keys cannot be copied
 * even from a compromised app. That needs a small native module (or a library such as
 * react-native-biometrics, if its signature format is adapted from RSA/DER to
 * raw P-256). Nothing else in the app changes when that lands.
 */
export class SoftwareDeviceKey implements DeviceKey {
  static async create(): Promise<SoftwareDeviceKey> {
    const signing = newSecret();
    const enc = newSecret();
    // One stored item holds both, so approving costs one biometric prompt.
    const both = new Uint8Array(64);
    both.set(signing);
    both.set(enc, 32);
    await SecureStore.setItemAsync(SECRET, b64uEncode(both), {
      requireAuthentication: true,
      keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
    });
    await SecureStore.setItemAsync(PUBLIC, publicKeyOf(signing));
    await SecureStore.setItemAsync(ENC_PUBLIC, publicKeyOf(enc));
    for (const bytes of [signing, enc, both]) bytes.fill(0);
    return new SoftwareDeviceKey();
  }

  static async load(): Promise<SoftwareDeviceKey | null> {
    return (await SecureStore.getItemAsync(PUBLIC)) ? new SoftwareDeviceKey() : null;
  }

  async publicKey(): Promise<string> {
    const pk = await SecureStore.getItemAsync(PUBLIC);
    if (!pk) throw new Error("this phone has no device key yet");
    return pk;
  }

  async encPublicKey(): Promise<string> {
    const pk = await SecureStore.getItemAsync(ENC_PUBLIC);
    if (!pk) throw new Error("this phone has no device key yet");
    return pk;
  }

  async unlock<T>(prompt: string, use: (key: UnlockedKey) => T, read?: (item: string) => Promise<string | null>): Promise<T> {
    const stored = read
      ? await read(SECRET)
      : await SecureStore.getItemAsync(SECRET, { requireAuthentication: true, authenticationPrompt: prompt });
    if (!stored) throw new Error("device key is missing; pair again");
    const both = b64uDecode(stored);
    if (both.length !== 64) throw new Error("device key is from an older version; pair again");
    const signing = both.slice(0, 32);
    const enc = both.slice(32);
    try {
      return use({
        sign: (obj) => signObject(signing, obj),
        open: (box, info) => openBox(enc, box, info),
      });
    } finally {
      // Best effort: JS strings (the stored copy) cannot be wiped, the bytes can.
      for (const bytes of [signing, enc, both]) bytes.fill(0);
    }
  }

  async destroy(): Promise<void> {
    await SecureStore.deleteItemAsync(SECRET);
    await SecureStore.deleteItemAsync(PUBLIC);
    await SecureStore.deleteItemAsync(ENC_PUBLIC);
  }
}
