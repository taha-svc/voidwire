/**
 * Application-layer messages carried inside the Noise NK channel, before the
 * binary mux starts. This layer authenticates the client; Noise NK only
 * authenticates the server.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, utf8 } from "../shared/encoding.js";

export const AUTH_DOMAIN = "voidwire/auth/1";
export const ENROLL_HASH_DOMAIN = "voidwire/enroll-code/1";
export const DEFAULT_ENROLLMENT_TTL_SECONDS = 600;

export interface TunnelLimits {
  maxFramePayloadBytes: number;
  initialStreamWindowBytes: number;
  initialConnectionWindowBytes: number;
}

export const DEFAULT_LIMITS: TunnelLimits = {
  maxFramePayloadBytes: 64 * 1024,
  initialStreamWindowBytes: 512 * 1024,
  initialConnectionWindowBytes: 4 * 1024 * 1024,
};

export interface VoidwireHello {
  type: "voidwire_hello";
  v: 1;
  tunnel: string;
  deviceId: string;
  publicKeyB64: string;
  enrollmentCode?: string;
}

export interface VoidwireChallenge {
  type: "voidwire_challenge";
  v: 1;
  nonce: string;
}

export interface VoidwireAuth {
  type: "voidwire_auth";
  v: 1;
  nonce: string;
  signature: string;
}

export interface VoidwireReady extends TunnelLimits {
  type: "voidwire_ready";
  v: 1;
  tunnel: string;
}

export interface VoidwireError {
  type: "voidwire_error";
  v: 1;
  code: string;
  message: string;
}

export interface DeviceIdentity {
  deviceId: string;
  publicKeyB64: string;
  publicKey: Uint8Array;
}

/** Derive a stable device id from the Ed25519 public key. */
export function deviceIdFromPublicKey(publicKey: Uint8Array): string {
  return bytesToHex(sha256(publicKey).slice(0, 16));
}

export function parseDeviceKey(secretKey: Uint8Array): DeviceIdentity {
  if (secretKey.byteLength !== 32) throw new Error("Invalid Ed25519 secret key (expected 32 bytes)");
  const publicKey = ed25519.getPublicKey(secretKey);
  return {
    deviceId: deviceIdFromPublicKey(publicKey),
    publicKeyB64: bytesToBase64(publicKey),
    publicKey,
  };
}

export function verifyDeviceKey(publicKeyB64: string): Uint8Array {
  const publicKey = base64ToBytes(publicKeyB64);
  if (publicKey.byteLength !== 32) throw new Error("Invalid Ed25519 public key");
  return publicKey;
}

export function enrollmentCodeHash(code: string): string {
  return bytesToHex(sha256(concatBytes(utf8(ENROLL_HASH_DOMAIN), new Uint8Array([0]), utf8(code))));
}

/** Bytes signed by the device key. Binds server static key, tunnel name, nonce and device key. */
export function authTranscript(input: {
  serverStaticPublicKey: Uint8Array;
  tunnel: string;
  nonce: Uint8Array;
  devicePublicKey: Uint8Array;
}): Uint8Array {
  return concatBytes(
    utf8(AUTH_DOMAIN),
    new Uint8Array([0]),
    input.serverStaticPublicKey,
    new Uint8Array([0]),
    utf8(input.tunnel),
    new Uint8Array([0]),
    input.nonce,
    new Uint8Array([0]),
    input.devicePublicKey,
  );
}

export function signAuth(input: Parameters<typeof authTranscript>[0], secretKey: Uint8Array): string {
  return bytesToBase64(ed25519.sign(authTranscript(input), secretKey));
}

export function verifyAuth(
  input: Parameters<typeof authTranscript>[0],
  signatureB64: string,
): boolean {
  try {
    const signature = base64ToBytes(signatureB64);
    if (signature.byteLength !== 64) return false;
    return ed25519.verify(signature, authTranscript(input), input.devicePublicKey);
  } catch {
    return false;
  }
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function randomCode(byteLength = 32): string {
  return bytesToBase64(randomBytes(byteLength))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function parseJsonMessage(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "string") return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function parseTunnelLimits(value: Record<string, unknown>): TunnelLimits | null {
  const max = value.maxFramePayloadBytes;
  const stream = value.initialStreamWindowBytes;
  const conn = value.initialConnectionWindowBytes;
  if (
    typeof max !== "number" ||
    typeof stream !== "number" ||
    typeof conn !== "number" ||
    !Number.isInteger(max) ||
    !Number.isInteger(stream) ||
    !Number.isInteger(conn) ||
    max <= 0 ||
    stream <= 0 ||
    conn <= 0
  ) {
    return null;
  }
  return {
    maxFramePayloadBytes: max,
    initialStreamWindowBytes: stream,
    initialConnectionWindowBytes: conn,
  };
}
