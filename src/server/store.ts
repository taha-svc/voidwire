/**
 * SQLite persistence for server state (relay/route, tunnels, pinned devices,
 * single-use enrollment codes, audit log) via sql.js (WASM SQLite, no native
 * build). The database lives at $VOIDWIRE_HOME/voidwire.sqlite and is
 * rewritten atomically (temp file + rename) on every save, guarded by a lock
 * file so the CLI and a running server can write safely.
 *
 * A pre-existing config.json is migrated once on first open.
 */
import initSqlJs, { type Database, type SqlJsStatic } from "sql.js";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { defaultHome } from "./keys.js";
import { deriveRelayRouteId, generateRelayRouteSecret } from "@getpaseo/relay/route-auth";
import type { AuditEntry, TunnelConfigFile, TunnelRecord } from "./types.js";

const SCHEMA_VERSION = 1;
const LOCK_TIMEOUT_MS = 3_000;
const LOCK_STALE_MS = 10_000;

// Top-level await: the package is ESM, so WASM SQLite is ready before any
// synchronous loadConfig/saveConfig call runs.
const SQL: SqlJsStatic = await initSqlJs();

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tunnels (
  name TEXT PRIMARY KEY,
  target_host TEXT NOT NULL,
  target_port INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  bandwidth_bps INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
  tunnel TEXT NOT NULL REFERENCES tunnels(name) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  public_key_b64 TEXT NOT NULL,
  added_at TEXT NOT NULL,
  label TEXT,
  PRIMARY KEY (tunnel, device_id)
);
CREATE TABLE IF NOT EXISTS enrollment_codes (
  tunnel TEXT NOT NULL REFERENCES tunnels(name) ON DELETE CASCADE,
  hash_hex TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  label TEXT,
  PRIMARY KEY (tunnel, hash_hex)
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  event TEXT NOT NULL,
  tunnel TEXT,
  device_id TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log (at);
`;

export function storePath(home = defaultHome()): string {
  return join(home, "voidwire.sqlite");
}

export function legacyConfigPath(home = defaultHome()): string {
  return join(home, "config.json");
}

function lockPath(home: string): string {
  return `${storePath(home)}.lock`;
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Cross-process advisory lock (O_EXCL lock file with stale detection). */
function withLock<T>(home: string, fn: () => T): T {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const path = lockPath(home);
  const started = Date.now();
  let fd: number | null = null;
  while (fd === null) {
    try {
      fd = openSync(path, "wx", 0o600);
      writeFileSync(fd, `${process.pid}\n`);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") throw error;
      try {
        if (Date.now() - statSync(path).mtimeMs > LOCK_STALE_MS) {
          unlinkSync(path);
          continue;
        }
      } catch {
        // Lock vanished between checks; retry.
      }
      if (Date.now() - started > LOCK_TIMEOUT_MS) {
        throw new Error(`Timed out waiting for store lock ${path}`);
      }
      sleepSync(10);
    }
  }
  try {
    return fn();
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore
    }
    try {
      unlinkSync(path);
    } catch {
      // ignore
    }
  }
}

function openDb(home: string): Database {
  const db = existsSync(storePath(home))
    ? new SQL.Database(readFileSync(storePath(home)))
    : new SQL.Database();
  db.exec("PRAGMA foreign_keys = ON");
  db.exec(SCHEMA);
  return db;
}

function persistDb(db: Database, home: string): void {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const bytes = Buffer.from(db.export());
  const tmp = `${storePath(home)}.tmp-${process.pid}`;
  writeFileSync(tmp, bytes, { mode: 0o600 });
  try {
    chmodSync(tmp, 0o600);
  } catch {
    // best effort
  }
  renameSync(tmp, storePath(home));
}

function getMeta(db: Database, key: string): string | null {
  const result = db.exec("SELECT value FROM meta WHERE key = ?", [key]);
  const value = result[0]?.values?.[0]?.[0];
  return typeof value === "string" ? value : null;
}

function setMeta(db: Database, key: string, value: string | null): void {
  if (value === null) {
    db.run("DELETE FROM meta WHERE key = ?", [key]);
    return;
  }
  db.run("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", [
    key,
    value,
  ]);
}

function readStateFromDb(db: Database): TunnelConfigFile | null {
  if (getMeta(db, "route.secretB64") === null) return null;
  const config: TunnelConfigFile = {
    version: 1,
    route: {
      secretB64: getMeta(db, "route.secretB64") ?? "",
      routeId: getMeta(db, "route.routeId") ?? "",
      rotatedAt: getMeta(db, "route.rotatedAt") ?? new Date(0).toISOString(),
    },
    tunnels: {},
  };
  // No fallback: a home without a saved relay has none until the operator picks one.
  const relayEndpoint = getMeta(db, "relay.endpoint");
  if (relayEndpoint) config.relay = { endpoint: relayEndpoint, useTls: getMeta(db, "relay.useTls") !== "false" };

  const tunnels = db.exec(
    "SELECT name, target_host, target_port, created_at, bandwidth_bps FROM tunnels ORDER BY name",
  )[0];
  for (const row of tunnels?.values ?? []) {
    const [name, targetHost, targetPort, createdAt, bandwidth] = row as [
      string,
      string,
      number,
      string,
      number | null,
    ];
    const record: TunnelRecord = {
      targetHost,
      targetPort: Number(targetPort),
      createdAt,
      devices: [],
      enrollmentCodes: [],
    };
    if (typeof bandwidth === "number" && bandwidth > 0) record.bandwidthBps = bandwidth;
    config.tunnels[name] = record;
  }

  const devices = db.exec(
    "SELECT tunnel, device_id, public_key_b64, added_at, label FROM devices ORDER BY added_at",
  )[0];
  for (const row of devices?.values ?? []) {
    const [tunnel, deviceId, publicKeyB64, addedAt, label] = row as [
      string,
      string,
      string,
      string,
      string | null,
    ];
    const record = config.tunnels[tunnel];
    if (!record) continue;
    record.devices.push({
      deviceId,
      publicKeyB64,
      addedAt,
      ...(label ? { label } : {}),
    });
  }

  const codes = db.exec(
    "SELECT tunnel, hash_hex, expires_at, label FROM enrollment_codes ORDER BY expires_at",
  )[0];
  for (const row of codes?.values ?? []) {
    const [tunnel, hashHex, expiresAt, label] = row as [string, string, string, string | null];
    const record = config.tunnels[tunnel];
    if (!record) continue;
    record.enrollmentCodes.push({
      hashHex,
      expiresAt,
      ...(label ? { label } : {}),
    });
  }
  return config;
}

function writeStateToDb(db: Database, config: TunnelConfigFile): void {
  db.exec("BEGIN");
  try {
    db.exec("DELETE FROM devices");
    db.exec("DELETE FROM enrollment_codes");
    db.exec("DELETE FROM tunnels");
    setMeta(db, "schema.version", String(SCHEMA_VERSION));
    setMeta(db, "relay.endpoint", config.relay?.endpoint ?? null);
    setMeta(db, "relay.useTls", config.relay ? (config.relay.useTls ? "true" : "false") : null);
    setMeta(db, "route.secretB64", config.route.secretB64);
    setMeta(db, "route.routeId", config.route.routeId);
    setMeta(db, "route.rotatedAt", config.route.rotatedAt);
    setMeta(db, "state.revision", String(Number(getMeta(db, "state.revision") ?? "0") + 1));
    for (const [name, tunnel] of Object.entries(config.tunnels)) {
      db.run(
        "INSERT INTO tunnels (name, target_host, target_port, created_at, bandwidth_bps) VALUES (?, ?, ?, ?, ?)",
        [name, tunnel.targetHost, tunnel.targetPort, tunnel.createdAt, tunnel.bandwidthBps ?? null],
      );
      for (const device of tunnel.devices) {
        db.run(
          "INSERT INTO devices (tunnel, device_id, public_key_b64, added_at, label) VALUES (?, ?, ?, ?, ?)",
          [name, device.deviceId, device.publicKeyB64, device.addedAt, device.label ?? null],
        );
      }
      for (const code of tunnel.enrollmentCodes) {
        db.run(
          "INSERT INTO enrollment_codes (tunnel, hash_hex, expires_at, label) VALUES (?, ?, ?, ?)",
          [name, code.hashHex, code.expiresAt, code.label ?? null],
        );
      }
    }
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

interface LegacyDevice {
  deviceId: string;
  publicKeyB64: string;
  addedAt: string;
  label?: string;
}
interface LegacyTunnel {
  targetHost: string;
  targetPort: number;
  createdAt: string;
  devices?: LegacyDevice[];
  enrollmentCodes?: { hashHex: string; expiresAt: string; label?: string }[];
  bandwidthBps?: number;
}
interface LegacyConfig {
  version?: number;
  relay?: { endpoint?: string; useTls?: boolean };
  route?: { secretB64?: string; routeId?: string; rotatedAt?: string };
  tunnels?: Record<string, LegacyTunnel>;
}

/** Import a pre-SQLite config.json once. The old file is renamed to config.json.migrated. */
function migrateLegacyConfig(home: string): void {
  const legacyPath = legacyConfigPath(home);
  if (!existsSync(legacyPath) || existsSync(storePath(home))) return;
  const legacy = JSON.parse(readFileSync(legacyPath, "utf8")) as LegacyConfig;
  const secretB64 = legacy.route?.secretB64 ?? generateRelayRouteSecret();
  const config: TunnelConfigFile = {
    version: 1,
    ...(legacy.relay?.endpoint
      ? { relay: { endpoint: legacy.relay.endpoint, useTls: legacy.relay.useTls !== false } }
      : {}),
    route: {
      secretB64,
      routeId: legacy.route?.routeId ?? deriveRelayRouteId(secretB64),
      rotatedAt: legacy.route?.rotatedAt ?? new Date().toISOString(),
    },
    tunnels: {},
  };
  for (const [name, tunnel] of Object.entries(legacy.tunnels ?? {})) {
    config.tunnels[name] = {
      targetHost: tunnel.targetHost,
      targetPort: tunnel.targetPort,
      createdAt: tunnel.createdAt,
      devices: (tunnel.devices ?? []).map((d) => ({ ...d })),
      enrollmentCodes: (tunnel.enrollmentCodes ?? []).map((c) => ({ ...c })),
      ...(tunnel.bandwidthBps ? { bandwidthBps: tunnel.bandwidthBps } : {}),
    };
  }
  const db = openDb(home);
  try {
    writeStateToDb(db, config);
    persistDb(db, home);
  } finally {
    db.close();
  }
  renameSync(legacyPath, `${legacyPath}.migrated`);
}

/** Read the whole state snapshot. Returns null when nothing is stored yet. */
export function loadState(home = defaultHome()): TunnelConfigFile | null {
  migrateLegacyConfig(home);
  if (!existsSync(storePath(home))) return null;
  const db = openDb(home);
  try {
    return readStateFromDb(db);
  } finally {
    db.close();
  }
}

/**
 * Read-modify-write under the store lock: `mutate` gets the latest saved state
 * and its changes are written back before any other writer can run. Use this
 * for every change made while another process may be writing (the CLI and a
 * running server). Saving a snapshot loaded earlier would undo whatever was
 * written in between, e.g. bring back a consumed code or a revoked device.
 */
export function updateState<T>(home: string, mutate: (state: TunnelConfigFile) => T): T {
  migrateLegacyConfig(home);
  return withLock(home, () => {
    const db = openDb(home);
    try {
      const state = readStateFromDb(db);
      if (!state) throw new Error(`No tunnel state at ${storePath(home)}`);
      const result = mutate(state);
      writeStateToDb(db, state);
      persistDb(db, home);
      return result;
    } finally {
      db.close();
    }
  });
}

/**
 * Replace the whole state snapshot atomically. Only safe when nothing else can
 * have written since `config` was loaded; prefer updateState.
 */
export function saveState(config: TunnelConfigFile, home = defaultHome()): void {
  migrateLegacyConfig(home);
  withLock(home, () => {
    const db = openDb(home);
    try {
      writeStateToDb(db, config);
      persistDb(db, home);
    } finally {
      db.close();
    }
  });
}

/** Change stamp for the server's polling watcher. */
export function storeMtimeMs(home = defaultHome()): number {
  try {
    const stat = statSync(storePath(home));
    return stat.mtimeMs + stat.size / 1e9;
  } catch {
    return 0;
  }
}

/** Monotonic revision counter bumped on every save. */
export function storeRevision(home = defaultHome()): number {
  migrateLegacyConfig(home);
  if (!existsSync(storePath(home))) return 0;
  const db = openDb(home);
  try {
    return Number(getMeta(db, "state.revision") ?? "0");
  } finally {
    db.close();
  }
}

/** Append an entry to the SQLite audit log (enroll, revoke, route rotation, ...). */
export function appendAudit(
  home: string,
  entry: { event: string; tunnel?: string | null; deviceId?: string | null; detail?: string | null; at?: string },
): void {
  migrateLegacyConfig(home);
  withLock(home, () => {
    const db = openDb(home);
    try {
      db.run("INSERT INTO audit_log (at, event, tunnel, device_id, detail) VALUES (?, ?, ?, ?, ?)", [
        entry.at ?? new Date().toISOString(),
        entry.event,
        entry.tunnel ?? null,
        entry.deviceId ?? null,
        entry.detail ?? null,
      ]);
      persistDb(db, home);
    } finally {
      db.close();
    }
  });
}

export function readAudit(home = defaultHome(), limit = 50): AuditEntry[] {
  migrateLegacyConfig(home);
  if (!existsSync(storePath(home))) return [];
  const db = openDb(home);
  try {
    const result = db.exec(
      "SELECT id, at, event, tunnel, device_id, detail FROM audit_log ORDER BY id DESC LIMIT ?",
      [limit],
    )[0];
    return (result?.values ?? []).map((row) => {
      const [id, at, event, tunnel, deviceId, detail] = row as [
        number,
        string,
        string,
        string | null,
        string | null,
        string | null,
      ];
      return { id: Number(id), at, event, tunnel, deviceId, detail };
    });
  } finally {
    db.close();
  }
}
