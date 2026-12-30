import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  exportPublicKey,
  exportSecretKey,
  generateKeyPair,
  importPublicKey,
  importSecretKey,
  type KeyPair,
} from "@getpaseo/relay/e2ee";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64ToBytes, bytesToHex } from "../shared/encoding.js";

/** Same on-disk shape as Paseo's $PASEO_HOME/daemon-keypair.json (v0.22.4 daemon-keypair.ts). */
interface KeyPairFile {
  v: 2;
  publicKeyB64: string;
  secretKeyB64: string;
}

export interface DaemonIdentity {
  keyPair: KeyPair;
  publicKeyB64: string;
  fingerprint: string;
}

export function defaultHome(): string {
  return process.env.VOIDWIRE_HOME || join(process.env.HOME || process.cwd(), ".voidwire");
}

export function keyPairPath(home: string): string {
  return join(home, "daemon-keypair.json");
}

export function writePrivateJson(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // Best effort on filesystems without POSIX modes.
  }
}

export function keyFingerprint(publicKey: Uint8Array): string {
  return `sha256:${bytesToHex(sha256(publicKey))}`;
}

/** Read the key file: Paseo's v2 shape, or `{publicKey, secretKey}` from earlier versions. */
function readKeyFile(path: string): { publicKeyB64: string; secretKeyB64: string } {
  const parsed = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  if (parsed.v === 2 && typeof parsed.publicKeyB64 === "string" && typeof parsed.secretKeyB64 === "string") {
    return { publicKeyB64: parsed.publicKeyB64, secretKeyB64: parsed.secretKeyB64 };
  }
  if (parsed.v === undefined && typeof parsed.publicKey === "string" && typeof parsed.secretKey === "string") {
    return { publicKeyB64: parsed.publicKey, secretKeyB64: parsed.secretKey };
  }
  throw new Error(`Invalid keypair file at ${path}`);
}

/**
 * Create the key file unless it exists. The key is written to a private temp
 * file and link()ed into place: the link fails if another process (say
 * `voidwire link` racing `voidwire serve` on a fresh home) got there first,
 * so there is only ever one key, and nobody reads a half-written file.
 */
function createKeyFile(path: string): void {
  const fresh = generateKeyPair();
  const file: KeyPairFile = {
    v: 2,
    publicKeyB64: exportPublicKey(fresh.publicKey),
    secretKeyB64: exportSecretKey(fresh.secretKey),
  };
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600, flag: "wx" });
  try {
    chmodSync(tmp, 0o600);
    linkSync(tmp, path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  } finally {
    unlinkSync(tmp);
  }
}

export function loadOrCreateKeyPair(home: string): DaemonIdentity {
  const path = keyPairPath(home);
  if (!existsSync(path)) createKeyFile(path);
  const file = readKeyFile(path);
  const keyPair: KeyPair = {
    publicKey: importPublicKey(file.publicKeyB64),
    secretKey: importSecretKey(file.secretKeyB64),
  };
  return {
    keyPair,
    publicKeyB64: file.publicKeyB64,
    fingerprint: keyFingerprint(keyPair.publicKey),
  };
}

/** Import a public key from the pairing offer and return its fingerprint. */
export function pinnedFingerprint(publicKeyB64: string): string {
  return keyFingerprint(importPublicKey(publicKeyB64));
}

export function decodeB64(input: string): Uint8Array {
  return base64ToBytes(input);
}
