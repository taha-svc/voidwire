import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { base64ToBytes, bytesToBase64 } from "../shared/encoding.js";
import { parseDeviceKey, randomBytes, type DeviceIdentity } from "../protocol/messages.js";
import type { DeviceCredentials } from "./wire-client.js";

interface DeviceFile {
  deviceId: string;
  publicKeyB64: string;
  secretKeyB64: string;
}

export function clientHome(): string {
  return process.env.VOIDWIRE_CLIENT_HOME || join(process.env.HOME || process.cwd(), ".voidwire-client");
}

export function devicePath(home = clientHome()): string {
  return join(home, "device.json");
}

/** Load this client's Ed25519 device key, creating it on first use (mode 0600). */
export function loadOrCreateDevice(home = clientHome()): DeviceCredentials & { publicKey: Uint8Array } {
  const path = devicePath(home);
  if (existsSync(path)) {
    const file = JSON.parse(readFileSync(path, "utf8")) as Partial<DeviceFile>;
    if (typeof file.secretKeyB64 !== "string") throw new Error(`Invalid device file at ${path}`);
    const secretKey = base64ToBytes(file.secretKeyB64);
    const identity = parseDeviceKey(secretKey);
    if (file.publicKeyB64 && file.publicKeyB64 !== identity.publicKeyB64) {
      throw new Error(`Device file at ${path} has a mismatched public key`);
    }
    return { deviceId: identity.deviceId, publicKeyB64: identity.publicKeyB64, secretKey, publicKey: identity.publicKey };
  }
  const secretKey = randomBytes(32);
  const identity: DeviceIdentity = parseDeviceKey(secretKey);
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const file: DeviceFile = {
    deviceId: identity.deviceId,
    publicKeyB64: identity.publicKeyB64,
    secretKeyB64: bytesToBase64(secretKey),
  };
  writeFileSync(path, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // best effort
  }
  return { deviceId: identity.deviceId, publicKeyB64: identity.publicKeyB64, secretKey, publicKey: identity.publicKey };
}
