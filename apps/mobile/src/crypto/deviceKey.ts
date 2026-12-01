import * as Crypto from "expo-crypto";
import * as SecureStore from "expo-secure-store";

import { b64uDecode, b64uEncode } from "@/protocol/base64url";

import { isValidSecretKey, publicKeyOf, signObject } from "./p256";

/**
 * The key that makes this phone an approver.
 *
 * `sign` is the only operation, on purpose: callers never see key material, so
 * the implementation behind it can change without touching the rest of the app.
 */
export interface DeviceKey {
  publicKey(): Promise<string>;
  /** Prompts for biometrics, then signs. Rejects if the user cancels. */
  sign(obj: unknown, prompt: string): Promise<string>;
  destroy(): Promise<void>;
}

const SECRET = "agentauth.device.sk";
const PUBLIC = "agentauth.device.pk";

/**
 * Software key held in the Keychain / Android Keystore-encrypted storage, read
 * only after a biometric check.
 *
 * LIMIT, and the first thing to replace: the private key is briefly in JS
 * memory while signing. The intended implementation generates a non-exportable
 * P-256 key inside the Secure Enclave (iOS) or StrongBox/TEE (Android) and asks
 * the hardware to sign, so the key cannot be copied even from a compromised
 * app. That needs a small native module (or a library such as
 * react-native-biometrics, if its signature format is adapted from RSA/DER to
 * raw P-256). Nothing else in the app changes when that lands.
 */
export class SoftwareDeviceKey implements DeviceKey {
  static async create(): Promise<SoftwareDeviceKey> {
    let secret = Crypto.getRandomBytes(32);
    while (!isValidSecretKey(secret)) secret = Crypto.getRandomBytes(32);
    await SecureStore.setItemAsync(SECRET, b64uEncode(secret), {
      requireAuthentication: true,
      keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
    });
    await SecureStore.setItemAsync(PUBLIC, publicKeyOf(secret));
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

  async sign(obj: unknown, prompt: string): Promise<string> {
    const stored = await SecureStore.getItemAsync(SECRET, {
      requireAuthentication: true,
      authenticationPrompt: prompt,
    });
    if (!stored) throw new Error("device key is missing; pair again");
    return signObject(b64uDecode(stored), obj);
  }

  async destroy(): Promise<void> {
    await SecureStore.deleteItemAsync(SECRET);
    await SecureStore.deleteItemAsync(PUBLIC);
  }
}
