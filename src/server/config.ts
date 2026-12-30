import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { isIP } from "node:net";
import { deriveRelayRouteId, generateRelayRouteSecret } from "@getpaseo/relay/route-auth";
import { type TunnelOffer, encodeTunnelLink } from "../protocol/offer.js";
import { RELAY_GUIDE_URL } from "../protocol/relay.js";
import {
  DEFAULT_ENROLLMENT_TTL_SECONDS,
  enrollmentCodeHash,
  randomCode,
} from "../protocol/messages.js";
import { defaultHome } from "./keys.js";
import { loadState, saveState, storeMtimeMs, storePath, updateState } from "./store.js";
import type {
  AuditEntry,
  DeviceRecord,
  EnrollmentCodeRecord,
  TunnelConfigFile,
  TunnelRecord,
} from "./types.js";

export type { AuditEntry, DeviceRecord, EnrollmentCodeRecord, TunnelConfigFile, TunnelRecord };
export { storePath, storeMtimeMs };

/** Path of the SQLite state database (formerly config.json). */
export function configPath(home = defaultHome()): string {
  return storePath(home);
}

export function isValidTunnelName(name: string): boolean {
  return /^[a-z0-9][a-z0-9_-]{0,62}$/.test(name);
}

/**
 * Look up a tunnel by a name that came off the wire. `tunnels` is a plain
 * object, so `tunnels["__proto__"]` or `tunnels["constructor"]` would return
 * Object.prototype members instead of undefined.
 */
export function findTunnel(config: TunnelConfigFile, name: unknown): TunnelRecord | undefined {
  if (typeof name !== "string" || !isValidTunnelName(name)) return undefined;
  return Object.hasOwn(config.tunnels, name) ? config.tunnels[name] : undefined;
}

/**
 * Cloud metadata services that sit inside ranges allowed below: Alibaba Cloud
 * (100.100.100.200, in 100.64.0.0/10) and AWS IMDS over IPv6 (fd00:ec2::254,
 * in fd00::/8). The usual 169.254.169.254 is link-local and refused anyway.
 * IPv6 entries are canonical (WHATWG URL serialisation).
 */
const METADATA_ADDRESSES = new Set(["100.100.100.200", "fd00:ec2::254"]);

/** Canonical text form of an IPv6 address, so every spelling of one address compares equal. */
function canonicalIpv6(address: string): string {
  return new URL(`http://[${address}]`).hostname.slice(1, -1);
}

/** Targets must stay loopback or private; never metadata or link-local. */
export function validateTarget(host: string, port: number): string | null {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "port must be 1-65535";
  const lower = host.trim().toLowerCase();
  if (!lower) return "host is required";
  if (lower === "localhost") return null;
  const family = isIP(lower);
  if (METADATA_ADDRESSES.has(family === 6 ? canonicalIpv6(lower) : lower)) {
    return "cloud metadata addresses are not allowed";
  }
  if (family === 4) {
    const parts = lower.split(".").map(Number);
    const [a, b] = parts as [number, number, number, number];
    if (a === 127) return null;
    if (a === 10) return null;
    if (a === 172 && b >= 16 && b <= 31) return null;
    if (a === 192 && b === 168) return null;
    if (a === 169 && b === 254) return "link-local and metadata addresses are not allowed";
    if (a === 100 && b >= 64 && b <= 127) return null;
    return "target must be a loopback or private address";
  }
  if (family === 6) {
    if (lower === "::1") return null;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return null;
    if (lower.startsWith("fe80")) return "link-local addresses are not allowed";
    return "target must be a loopback or private address";
  }
  return "target must be an IP address or localhost";
}

export function generateRoute(): TunnelConfigFile["route"] {
  const secretB64 = generateRelayRouteSecret();
  return { secretB64, routeId: deriveRelayRouteId(secretB64), rotatedAt: new Date().toISOString() };
}

/** Read the persisted state from SQLite (migrating a legacy config.json once). */
export function loadConfig(home = defaultHome()): TunnelConfigFile | null {
  return loadState(home);
}

export function saveConfig(config: TunnelConfigFile, home = defaultHome()): void {
  saveState(config, home);
}

export function loadOrCreateConfig(home = defaultHome()): TunnelConfigFile {
  const existing = loadConfig(home);
  if (existing) return existing;
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const config: TunnelConfigFile = {
    version: 1,
    route: generateRoute(),
    tunnels: {},
  };
  saveConfig(config, home);
  return config;
}

export function parseEndpoint(endpoint: string): { host: string; port: number; isIpv6: boolean } {
  const trimmed = endpoint.trim();
  const v6 = trimmed.match(/^\[([^\]]+)\]:(\d{1,5})$/);
  if (v6) return { host: v6[1]!, port: Number(v6[2]), isIpv6: true };
  const v4 = trimmed.match(/^(.+):(\d{1,5})$/);
  if (!v4) throw new Error("Relay endpoint must be host:port");
  const port = Number(v4[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid relay port");
  return { host: v4[1]!, port, isIpv6: false };
}

/** Relay WebSocket URL, matching Paseo's buildRelayWebSocketUrl (relay protocol v2). */
export function buildRelayUrl(input: {
  endpoint: string;
  useTls: boolean;
  serverId: string;
  role: "server" | "client";
  connectionId?: string;
}): string {
  const { host, port, isIpv6 } = parseEndpoint(input.endpoint);
  const protocol = input.useTls ? "wss" : "ws";
  const url = new URL(`${protocol}://${isIpv6 ? `[${host}]` : host}:${port}/ws`);
  url.searchParams.set("serverId", input.serverId);
  url.searchParams.set("role", input.role);
  url.searchParams.set("v", "2");
  if (input.connectionId) url.searchParams.set("connectionId", input.connectionId);
  return url.toString();
}

/** Shown wherever a relay is needed but none has been chosen. */
export const NO_RELAY_MESSAGE =
  `No relay configured. Run your own (Paseo's open-source relay, see ${RELAY_GUIDE_URL}) and pass ` +
  "--relay wss://relay.example.com or set VOIDWIRE_RELAY; for a short test only, --relay paseo " +
  "uses Paseo's public relay.";

/**
 * Apply a change to the latest saved state under the store lock (see
 * updateState). All writers that can race with another process go through this.
 */
export function updateConfig<T>(home: string, mutate: (config: TunnelConfigFile) => T): T {
  return updateState(home, mutate);
}

/**
 * Mint a single-use enrollment code for a tunnel and return its pairing link.
 * The code is added to the latest saved state, not to `config`, so a copy
 * loaded earlier can't undo enrollments or revocations saved since; `config`
 * gets the saved code list so callers holding it stay in step.
 */
export function mintEnrollmentLink(
  config: TunnelConfigFile,
  home: string,
  tunnelName: string,
  options: { ttlSeconds?: number; label?: string; publicKeyB64: string } = { publicKeyB64: "" },
): { link: string; offer: TunnelOffer; expiresAt: string; code: string } {
  const ttl = options.ttlSeconds ?? DEFAULT_ENROLLMENT_TTL_SECONDS;
  if (!Number.isInteger(ttl) || ttl < 30 || ttl > 86400) throw new Error("ttlSeconds must be 30-86400");
  const code = randomCode(32);
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
  const record: EnrollmentCodeRecord = {
    hashHex: enrollmentCodeHash(code),
    expiresAt,
    ...(options.label ? { label: options.label } : {}),
  };
  const saved = updateConfig(home, (latest) => {
    const tunnel = findTunnel(latest, tunnelName);
    if (!tunnel) throw new Error(`Unknown tunnel "${tunnelName}"`);
    if (!latest.relay) throw new Error(NO_RELAY_MESSAGE);
    pruneExpiredCodes(latest);
    tunnel.enrollmentCodes.push(record);
    return {
      relay: { ...latest.relay },
      routeId: latest.route.routeId,
      codes: tunnel.enrollmentCodes.map((c) => ({ ...c })),
    };
  });
  const local = findTunnel(config, tunnelName);
  if (local) local.enrollmentCodes = saved.codes;
  const offer: TunnelOffer = {
    v: 1,
    relay: saved.relay,
    serverId: saved.routeId,
    serverPublicKeyB64: options.publicKeyB64,
    tunnel: tunnelName,
    code,
    ...(options.label ? { label: options.label } : {}),
  };
  return { link: encodeTunnelLink(offer), offer, expiresAt, code };
}

/**
 * Consume a single-use enrollment code and pin `device`, atomically with
 * respect to every other writer. Returns the consumed code record (for its
 * label), or null when the code is unknown, expired or already used, or when
 * the device id is already pinned to a different key.
 */
export function consumeEnrollmentCode(
  home: string,
  tunnelName: string,
  codeHash: string,
  device: Omit<DeviceRecord, "label">,
): EnrollmentCodeRecord | null {
  return updateConfig(home, (latest) => {
    const tunnel = findTunnel(latest, tunnelName);
    if (!tunnel) return null;
    const now = Date.now();
    const index = tunnel.enrollmentCodes.findIndex(
      (c) => c.hashHex === codeHash && Date.parse(c.expiresAt) > now,
    );
    if (index === -1) return null;
    const existing = tunnel.devices.find((d) => d.deviceId === device.deviceId);
    if (existing && existing.publicKeyB64 !== device.publicKeyB64) return null;
    const [record] = tunnel.enrollmentCodes.splice(index, 1);
    if (!existing) {
      tunnel.devices.push({ ...device, ...(record!.label ? { label: record!.label } : {}) });
    }
    return record!;
  });
}

/** Remove a pinned device. Returns false when the tunnel has no such device. */
export function revokeDevice(home: string, tunnelName: string, deviceId: string): boolean {
  return updateConfig(home, (latest) => {
    const tunnel = findTunnel(latest, tunnelName);
    if (!tunnel) return false;
    const before = tunnel.devices.length;
    tunnel.devices = tunnel.devices.filter((d) => d.deviceId !== deviceId);
    return tunnel.devices.length !== before;
  });
}

export function pruneExpiredCodes(config: TunnelConfigFile): void {
  const now = Date.now();
  for (const tunnel of Object.values(config.tunnels)) {
    tunnel.enrollmentCodes = tunnel.enrollmentCodes.filter((c) => Date.parse(c.expiresAt) > now);
  }
}

export function configMtimeMs(home = defaultHome()): number {
  return storeMtimeMs(home);
}

/** Set or clear the per-direction bandwidth cap for a tunnel (bytes/second). */
export function setTunnelBandwidth(
  config: TunnelConfigFile,
  tunnelName: string,
  bandwidthBps: number | null,
): void {
  const tunnel = config.tunnels[tunnelName];
  if (!tunnel) throw new Error(`Unknown tunnel "${tunnelName}"`);
  if (bandwidthBps === null || bandwidthBps === 0) delete tunnel.bandwidthBps;
  else tunnel.bandwidthBps = bandwidthBps;
}
