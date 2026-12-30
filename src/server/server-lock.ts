/**
 * One running server per home. The relay keeps a single control socket per
 * route and a single data socket per connection, so a second server on the
 * same home (same rt-* route) would keep replacing the first and break every
 * client session. The server holds `<home>/server.lock` while it runs.
 *
 * A lock is live while its holder refreshes the file's mtime (every
 * HEARTBEAT_MS). It is stale once the heartbeat stops, or immediately when the
 * holder's pid is gone on this host. A lock with this process's own pid that
 * no VoidwireServer here holds is stale too: in a container the server is
 * pid 1 on every start, so the pid alone can't tell a restart from a live
 * holder.
 */
import { closeSync, mkdirSync, openSync, readFileSync, statSync, unlinkSync, utimesSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { join, resolve } from "node:path";

const HEARTBEAT_MS = 10_000;
const STALE_AFTER_MS = 30_000;
const heldHomes = new Set<string>();

export class ServerAlreadyRunningError extends Error {
  constructor(
    readonly home: string,
    readonly pid: number | null,
  ) {
    super(`A voidwire server is already running for ${home}${pid ? ` (pid ${pid})` : ""}`);
    this.name = "ServerAlreadyRunningError";
  }
}

export interface ServerLock {
  release(): void;
}

export function serverLockPath(home: string): string {
  return join(home, "server.lock");
}

interface LockInfo {
  pid: number | null;
  hostname: string | null;
}

function readLock(path: string): LockInfo {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    return {
      pid: typeof parsed.pid === "number" ? parsed.pid : null,
      hostname: typeof parsed.hostname === "string" ? parsed.hostname : null,
    };
  } catch {
    return { pid: null, hostname: null };
  }
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function isLive(path: string, home: string): { live: boolean; pid: number | null } {
  let mtimeMs: number;
  try {
    mtimeMs = statSync(path).mtimeMs;
  } catch {
    return { live: false, pid: null };
  }
  const info = readLock(path);
  if (Date.now() - mtimeMs > STALE_AFTER_MS) return { live: false, pid: info.pid };
  if (info.pid === null || info.hostname !== hostname()) return { live: true, pid: info.pid };
  if (info.pid === process.pid) return { live: heldHomes.has(home), pid: info.pid };
  return { live: pidAlive(info.pid), pid: info.pid };
}

/** Take the per-home server lock or throw ServerAlreadyRunningError. */
export function acquireServerLock(homeInput: string): ServerLock {
  const home = resolve(homeInput);
  const path = serverLockPath(home);
  mkdirSync(home, { recursive: true, mode: 0o700 });
  for (let attempt = 0; ; attempt += 1) {
    let fd: number;
    try {
      fd = openSync(path, "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST" || attempt > 2) throw error;
      const holder = isLive(path, home);
      if (holder.live) throw new ServerAlreadyRunningError(home, holder.pid);
      try {
        unlinkSync(path);
      } catch {
        // Someone else removed it first; retry.
      }
      continue;
    }
    writeSync(fd, `${JSON.stringify({ pid: process.pid, hostname: hostname(), startedAt: new Date().toISOString() })}\n`);
    closeSync(fd);
    heldHomes.add(home);
    const heartbeat = setInterval(() => {
      const now = new Date();
      try {
        utimesSync(path, now, now);
      } catch {
        // The file is recreated by the next start; nothing to do here.
      }
    }, HEARTBEAT_MS);
    heartbeat.unref?.();
    const onExit = () => release();
    process.once("exit", onExit);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      clearInterval(heartbeat);
      process.removeListener("exit", onExit);
      heldHomes.delete(home);
      try {
        unlinkSync(path);
      } catch {
        // Already gone.
      }
    };
    return { release };
  }
}
