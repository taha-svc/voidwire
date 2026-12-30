import { WebSocket } from "ws";
import { formatRelayPreimageAuthHeader } from "@getpaseo/relay/route-auth";
import {
  openDaemonSecureChannel,
  type SecureChannel,
  type Transport as SecureTransport,
  type TransportMessage,
} from "@getpaseo/relay/e2ee";
import {
  loadConfig,
  buildRelayUrl,
  consumeEnrollmentCode,
  findTunnel,
  NO_RELAY_MESSAGE,
  configMtimeMs,
  pruneExpiredCodes,
  storePath,
  type TunnelConfigFile,
} from "./config.js";
import { appendAudit } from "./store.js";
import type { RelayConfig } from "../protocol/relay.js";
import { acquireServerLock, type ServerLock } from "./server-lock.js";
import { CongestionMonitor } from "../shared/congestion.js";
import { defaultHome, loadOrCreateKeyPair, type DaemonIdentity } from "./keys.js";
import { silentLogger, TunnelSession, type SessionLogger, type SharedBandwidth } from "./tunnel-session.js";
import { TokenBucket } from "../shared/rate-limit.js";
import {
  DEFAULT_LIMITS,
  enrollmentCodeHash,
  parseJsonMessage,
  randomBytes,
  verifyAuth,
  verifyDeviceKey,
  deviceIdFromPublicKey,
} from "../protocol/messages.js";
import { bytesToBase64, bytesToBase64Url } from "../shared/encoding.js";

export interface VoidwireServerOptions {
  home?: string;
  logger?: SessionLogger;
  /** Test hook: override WebSocket construction. */
  createWebSocket?: (url: string, headers: Record<string, string>) => WebSocket;
  /** Disable automatic relay reconnect (tests). */
  autoReconnect?: boolean;
  /** Override relay timeouts (tests). Defaults follow Paseo's daemon. */
  timings?: VoidwireServerTimings;
  /**
   * Relay connections that haven't authenticated yet, at most (default 64).
   * Anyone who knows the route can open them; past the cap the oldest one is
   * dropped, so a flood can't exhaust the server and a real client, which
   * authenticates within a round trip or two, still gets in.
   */
  maxPendingAdmissions?: number;
}

/** Relay timeouts, as in Paseo's relay-transport.ts and secure-relay-ingress.ts. */
export interface VoidwireServerTimings {
  /** Close a relay connection that hasn't finished the Noise handshake (15 s). */
  handshakeTimeoutMs?: number;
  /** Reconnect when an open control socket gets no relay message, normally the initial sync (8 s). */
  controlReadyTimeoutMs?: number;
  /** WebSocket ping interval on the control socket (10 s). */
  controlPingIntervalMs?: number;
  /** Reconnect when nothing, not even a pong, arrived on the control socket for this long (30 s). */
  controlStaleTimeoutMs?: number;
  /** Give up on a data socket whose upgrade hasn't completed (15 s); the next sync retries it. */
  dataOpenTimeoutMs?: number;
}

const DEFAULT_TIMINGS: Required<VoidwireServerTimings> = {
  handshakeTimeoutMs: 15_000,
  controlReadyTimeoutMs: 8_000,
  controlPingIntervalMs: 10_000,
  controlStaleTimeoutMs: 30_000,
  dataOpenTimeoutMs: 15_000,
};

interface PendingAdmission {
  nonce: Uint8Array;
  tunnel: string;
  deviceId: string;
  publicKey: Uint8Array;
  enrolling: boolean;
  codeHash?: string;
  expiresAt: number;
}

interface ActiveConnection {
  connectionId: string;
  ws: WebSocket;
  channel: SecureChannel | null;
  congestion: CongestionMonitor | null;
  /** Set once the device has authenticated; until then the connection is pending. */
  deviceId: string | null;
  tunnel: string | null;
  close: () => void;
}

/** Adapter that lets TunnelSession run over a SecureChannel. */
interface SessionChannel {
  readyState: number;
  send: (data: string | Uint8Array | ArrayBuffer) => Promise<void> | void;
  close: (code?: number, reason?: string) => void;
  on: (event: "message" | "close" | "error", listener: (...args: unknown[]) => void) => void;
  isCongested: () => boolean;
  onWritable: (listener: () => void) => () => void;
}

/** Same as Paseo's relay-transport: bound the upgrade, and don't deflate ciphertext. */
const RELAY_WEBSOCKET_OPTIONS = { handshakeTimeout: 10_000, perMessageDeflate: false } as const;
const DEFAULT_MAX_PENDING_ADMISSIONS = 64;
const ADMISSION_TIMEOUT_MS = 15_000;
const AUTH_TIMEOUT_MS = 15_000;

function wsTransport(ws: WebSocket, congestion?: CongestionMonitor): SecureTransport {
  return {
    send: (data) => {
      ws.send(data);
      congestion?.notifySent();
    },
    close: (code, reason) => {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(code, reason);
      }
    },
    onmessage: null,
    onclose: null,
    onerror: null,
  };
}

function wsMessageToTransport(data: unknown, isBinary: boolean): TransportMessage {
  if (isBinary) {
    if (data instanceof ArrayBuffer) return { data, isBinary: true };
    if (Array.isArray(data)) {
      const merged = Buffer.concat(data as Buffer[]);
      return {
        data: toArrayBufferFromBytes(merged),
        isBinary: true,
      };
    }
    if (ArrayBuffer.isView(data)) {
      const view = data as Uint8Array;
      return { data: toArrayBufferFromBytes(view), isBinary: true };
    }
    return { data: new ArrayBuffer(0), isBinary: true };
  }
  return {
    data: Buffer.isBuffer(data) ? data.toString("utf8") : String(data),
    isBinary: false,
  };
}

function toArrayBufferFromBytes(bytes: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(out).set(new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
  return out;
}

export class VoidwireServer {
  readonly home: string;
  readonly identity: DaemonIdentity;
  private readonly logger: SessionLogger;
  private readonly createWebSocket: (url: string, headers: Record<string, string>) => WebSocket;
  private readonly autoReconnect: boolean;
  private readonly timings: Required<VoidwireServerTimings>;
  private readonly maxPendingAdmissions: number;
  private config: TunnelConfigFile;
  private configStamp = 0;
  private stopped = false;
  private controlWs: WebSocket | null = null;
  private controlPing: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private readonly dataSockets = new Map<string, ActiveConnection>();
  private watcher: ReturnType<typeof setInterval> | null = null;
  private lock: ServerLock | null = null;
  /** One budget per tunnel, shared by every channel and device using it. */
  private readonly bandwidth = new Map<string, { bps: number; buckets: SharedBandwidth }>();

  constructor(options: VoidwireServerOptions = {}) {
    this.home = options.home ?? defaultHome();
    this.logger = options.logger ?? silentLogger;
    this.autoReconnect = options.autoReconnect ?? true;
    this.timings = { ...DEFAULT_TIMINGS, ...options.timings };
    this.maxPendingAdmissions = Math.max(1, options.maxPendingAdmissions ?? DEFAULT_MAX_PENDING_ADMISSIONS);
    this.createWebSocket =
      options.createWebSocket ?? ((url, headers) => new WebSocket(url, { headers, ...RELAY_WEBSOCKET_OPTIONS }));
    this.identity = loadOrCreateKeyPair(this.home);
    const config = loadConfig(this.home);
    if (!config) throw new Error(`No tunnel config at ${storePath(this.home)}; run "voidwire serve" first`);
    this.config = config;
    this.configStamp = configMtimeMs(this.home);
  }

  /** The relay chosen for this home (start() refuses to run without one). */
  private get relay(): RelayConfig {
    if (!this.config.relay) throw new Error(NO_RELAY_MESSAGE);
    return this.config.relay;
  }

  get routeId(): string {
    return this.config.route.routeId;
  }

  get relayControlsOpen(): boolean {
    return this.controlWs?.readyState === WebSocket.OPEN;
  }

  /**
   * Throws when no relay has been chosen for this home, and
   * ServerAlreadyRunningError when another server runs for it.
   */
  start(): void {
    this.reloadConfig();
    if (!this.config.relay) throw new Error(NO_RELAY_MESSAGE);
    this.lock = acquireServerLock(this.home);
    this.stopped = false;
    this.connectControl();
    this.watcher = setInterval(() => this.watchConfig(), 2_000);
    this.watcher.unref?.();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.lock?.release();
    this.lock = null;
    if (this.watcher) clearInterval(this.watcher);
    this.watcher = null;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    if (this.controlPing) clearInterval(this.controlPing);
    this.controlPing = null;
    for (const conn of Array.from(this.dataSockets.values())) conn.close();
    this.dataSockets.clear();
    try {
      this.controlWs?.close();
    } catch {
      // ignore
    }
    this.controlWs = null;
  }

  private reloadConfig(): boolean {
    try {
      const fresh = loadConfig(this.home);
      if (!fresh) return false;
      // A new route or a new relay means a new control socket.
      const moved =
        fresh.route.routeId !== this.config.route.routeId ||
        (fresh.relay !== undefined &&
          (fresh.relay.endpoint !== this.config.relay?.endpoint || fresh.relay.useTls !== this.config.relay?.useTls));
      // A relay removed from the store keeps the server on the one it has.
      this.config = fresh.relay || !this.config.relay ? fresh : { ...fresh, relay: this.config.relay };
      this.configStamp = configMtimeMs(this.home);
      pruneExpiredCodes(this.config);
      return moved;
    } catch (error) {
      this.logger.warn("Could not reload tunnel config; keeping previous one", {
        err: String(error),
      });
      return false;
    }
  }

  /** Watch the config file: a new route or relay reconnects; revoked devices lose live channels. */
  private watchConfig(): void {
    if (this.stopped) return;
    const stamp = configMtimeMs(this.home);
    if (stamp !== this.configStamp) {
      const moved = this.reloadConfig();
      if (moved) {
        this.logger.info("Relay or route changed; reconnecting control socket", {
          relay: this.relay.endpoint,
          routeId: this.config.route.routeId,
        });
        for (const conn of Array.from(this.dataSockets.values())) conn.close();
        this.dataSockets.clear();
        try {
          this.controlWs?.close();
        } catch {
          // ignore
        }
        return;
      }
    }
    for (const conn of Array.from(this.dataSockets.values())) {
      if (!conn.deviceId || !conn.tunnel) continue;
      const tunnel = findTunnel(this.config, conn.tunnel);
      if (!tunnel || !tunnel.devices.some((d) => d.deviceId === conn.deviceId)) {
        this.logger.info("Closing channel for revoked device", { deviceId: conn.deviceId });
        conn.close();
      }
    }
  }

  /** The tunnel's shared buckets; a changed cap starts a fresh budget for new sessions. */
  private bandwidthFor(tunnel: string, bps: number | undefined): SharedBandwidth | undefined {
    if (!bps) {
      this.bandwidth.delete(tunnel);
      return undefined;
    }
    const current = this.bandwidth.get(tunnel);
    if (current?.bps === bps) return current.buckets;
    const buckets = { outbound: new TokenBucket(bps), inbound: new TokenBucket(bps) };
    this.bandwidth.set(tunnel, { bps, buckets });
    return buckets;
  }

  private relayAuthHeader(): string {
    return formatRelayPreimageAuthHeader(this.config.route.secretB64);
  }

  private connectControl(): void {
    if (this.stopped) return;
    const url = buildRelayUrl({
      endpoint: this.relay.endpoint,
      useTls: this.relay.useTls,
      serverId: this.config.route.routeId,
      role: "server",
    });
    let ws: WebSocket;
    try {
      ws = this.createWebSocket(url, { Authorization: this.relayAuthHeader() });
    } catch (error) {
      this.logger.warn("Control socket construction failed", { err: String(error) });
      this.scheduleReconnect();
      return;
    }
    this.controlWs = ws;
    let ready = false;
    let lastSeenAt = Date.now();
    let readyTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    const stopTimers = () => {
      if (readyTimer) clearTimeout(readyTimer);
      readyTimer = null;
      if (pingTimer) clearInterval(pingTimer);
      if (this.controlPing === pingTimer) this.controlPing = null;
      pingTimer = null;
    };

    ws.on("open", () => {
      if (this.controlWs !== ws) return;
      this.logger.info("Relay control socket open", { routeId: this.config.route.routeId });
      lastSeenAt = Date.now();
      // The relay answers a new control socket with sync right away; silence
      // means the connection is wedged somewhere between us and the relay.
      readyTimer = setTimeout(() => {
        if (this.controlWs !== ws || ready) return;
        this.logger.warn("Relay sent nothing on the control socket; reconnecting", {});
        ws.terminate();
      }, this.timings.controlReadyTimeoutMs);
      readyTimer.unref?.();
      // A half-open socket never emits "close": a missing pong is the only sign.
      pingTimer = setInterval(() => {
        if (this.controlWs !== ws || ws.readyState !== WebSocket.OPEN) return;
        if (Date.now() - lastSeenAt > this.timings.controlStaleTimeoutMs) {
          this.logger.warn("Relay control socket went quiet; reconnecting", {});
          ws.terminate();
          return;
        }
        try {
          ws.ping();
        } catch {
          ws.terminate();
        }
      }, this.timings.controlPingIntervalMs);
      pingTimer.unref?.();
      this.controlPing = pingTimer;
    });
    ws.on("pong", () => {
      lastSeenAt = Date.now();
    });
    ws.on("message", (raw) => {
      lastSeenAt = Date.now();
      const msg = parseJsonMessage(raw.toString());
      if (!msg) return;
      if (!ready) {
        ready = true;
        this.reconnectAttempt = 0;
        if (readyTimer) clearTimeout(readyTimer);
        readyTimer = null;
      }
      if (msg.type === "ping") {
        try {
          ws.send(JSON.stringify({ type: "pong", ts: Date.now() }));
        } catch {
          // ignore
        }
        return;
      }
      if (msg.type === "sync" && Array.isArray(msg.connectionIds)) {
        for (const id of msg.connectionIds) if (typeof id === "string") this.ensureDataSocket(id);
        return;
      }
      if (msg.type === "connected" && typeof msg.connectionId === "string") {
        this.ensureDataSocket(msg.connectionId);
        return;
      }
      if (msg.type === "disconnected" && typeof msg.connectionId === "string") {
        this.dataSockets.get(msg.connectionId)?.close();
      }
    });
    ws.on("close", () => {
      stopTimers();
      if (this.controlWs !== ws) return;
      this.logger.warn("Relay control socket closed", {});
      this.controlWs = null;
      this.scheduleReconnect();
    });
    ws.on("error", (error) => {
      this.logger.warn("Relay control socket error", { err: String(error) });
    });
    ws.on("unexpected-response", (_req, res) => {
      this.logger.warn("Relay rejected control socket upgrade", {
        status: res.statusCode,
        reason: String(res.headers["x-paseo-relay-error"] ?? ""),
      });
      // With a listener attached, ws leaves the handshake to us: without this
      // no "close" fires, scheduleReconnect never runs, and one 502 from the
      // relay's proxy leaves the server offline until it is restarted.
      res.resume();
      ws.terminate();
    });
  }

  private scheduleReconnect(): void {
    if (this.stopped || !this.autoReconnect || this.reconnectTimer) return;
    this.reconnectAttempt += 1;
    const base = Math.min(30_000, 500 * 2 ** Math.min(this.reconnectAttempt, 6));
    const delay = Math.round(base * (0.5 + Math.random() * 0.5));
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connectControl();
    }, delay);
    this.reconnectTimer.unref?.();
  }

  private ensureDataSocket(connectionId: string): void {
    if (this.stopped || this.dataSockets.has(connectionId)) return;
    this.dropOldestPending(this.maxPendingAdmissions - 1);
    const url = buildRelayUrl({
      endpoint: this.relay.endpoint,
      useTls: this.relay.useTls,
      serverId: this.config.route.routeId,
      role: "server",
      connectionId,
    });
    let ws: WebSocket;
    try {
      ws = this.createWebSocket(url, { Authorization: this.relayAuthHeader() });
    } catch (error) {
      this.logger.warn("Data socket construction failed", { connectionId, err: String(error) });
      return;
    }
    const conn: ActiveConnection = {
      connectionId,
      ws,
      channel: null,
      congestion: new CongestionMonitor(() => (ws as { bufferedAmount?: number }).bufferedAmount ?? 0),
      deviceId: null,
      tunnel: null,
      close: () => {
        if (this.dataSockets.get(connectionId) === conn) this.dataSockets.delete(connectionId);
        conn.congestion?.dispose();
        try {
          conn.channel?.close();
        } catch {
          // ignore
        }
        try {
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.close();
        } catch {
          // ignore
        }
      },
    };
    this.dataSockets.set(connectionId, conn);
    // A data socket stuck in CONNECTING would block this connectionId for good:
    // ensureDataSocket skips ids it already has, so the relay's sync can't retry.
    const openTimer = setTimeout(() => {
      if (ws.readyState === WebSocket.OPEN) return;
      this.logger.warn("Relay data socket did not open; giving up", { connectionId });
      ws.terminate();
    }, this.timings.dataOpenTimeoutMs);
    openTimer.unref?.();
    ws.on("open", () => {
      clearTimeout(openTimer);
      void this.handleDataSocket(conn);
    });
    ws.on("close", () => {
      clearTimeout(openTimer);
      if (this.dataSockets.get(connectionId) === conn) this.dataSockets.delete(connectionId);
      conn.congestion?.dispose();
    });
    ws.on("error", (error) => {
      this.logger.warn("Relay data socket error", { connectionId, err: String(error) });
    });
  }

  /** Close the oldest unauthenticated connections until at most `keep` remain. */
  private dropOldestPending(keep: number): void {
    const pending = Array.from(this.dataSockets.values()).filter((c) => !c.deviceId);
    for (const conn of pending.slice(0, Math.max(0, pending.length - keep))) {
      this.logger.warn("Too many unauthenticated relay connections; dropping the oldest", {
        connectionId: conn.connectionId,
      });
      conn.close();
    }
  }

  private async handleDataSocket(conn: ActiveConnection): Promise<void> {
    // Like Paseo's secure-relay-ingress: a peer that never completes the Noise
    // handshake is cut off instead of holding a socket forever.
    const handshakeTimer = setTimeout(() => {
      this.logger.warn("Relay handshake timed out", { connectionId: conn.connectionId });
      conn.close();
    }, this.timings.handshakeTimeoutMs);
    handshakeTimer.unref?.();
    conn.ws.once("close", () => clearTimeout(handshakeTimer));
    const congestion = conn.congestion ?? new CongestionMonitor(() => 0);
    const transport = wsTransport(conn.ws, congestion);
    conn.ws.on("message", (data, isBinary) => {
      transport.onmessage?.(wsMessageToTransport(data, isBinary));
    });
    conn.ws.on("close", (code, reason) => {
      transport.onclose?.(code, reason?.toString?.() ?? "");
    });
    conn.ws.on("error", (error) => {
      transport.onerror?.(error instanceof Error ? error : new Error(String(error)));
    });
    let session: TunnelSession | null = null;
    let pending: PendingAdmission | null = null;
    let authenticated = false;
    let admissionTimer: ReturnType<typeof setTimeout> | null = null;
    let channel: SecureChannel | null = null;

    const closeAll = (code?: number, reason?: string) => {
      if (admissionTimer) clearTimeout(admissionTimer);
      admissionTimer = null;
      if (session) session.close(code ?? 1000, reason ?? "closed");
      else conn.close();
    };

    // TunnelSession owns the channel once authenticated.
    const listeners = new Map<string, Set<(...args: unknown[]) => void>>();
    const sessionChannel: SessionChannel = {
      readyState: 1,
      send: (d) => {
        if (typeof d === "string") return channel!.send(d);
        const bytes = d instanceof Uint8Array ? d : new Uint8Array(d);
        return channel!.send(toArrayBufferFromBytes(bytes));
      },
      close: (code = 1000, reason = "") => channel!.close(code, reason),
      on: (event, listener) => {
        let set = listeners.get(event);
        if (!set) listeners.set(event, (set = new Set()));
        set.add(listener);
      },
      isCongested: () => congestion.isCongested,
      onWritable: (listener) => congestion.onWritable(listener),
    };
    const emit = (event: string, ...args: unknown[]) => {
      for (const listener of listeners.get(event) ?? []) listener(...args);
    };

    const sendJson = async (value: unknown) => {
      if (!channel) return;
      await channel.send(JSON.stringify(value)).catch(() => {});
    };

    const fail = async (code: string, message: string) => {
      await sendJson({ type: "voidwire_error", v: 1, code, message });
      // Give the encrypted error frame time to flush before closing the socket.
      const flushDeadline = Date.now() + 250;
      while (
        Date.now() < flushDeadline &&
        (conn.ws.readyState === WebSocket.OPEN ? conn.ws.bufferedAmount > 0 : false)
      ) {
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
      if (admissionTimer) clearTimeout(admissionTimer);
      admissionTimer = null;
      if (session) session.close(1008, message);
      else conn.close();
    };

    const handleHello = async (msg: Record<string, unknown>) => {
      if (pending) {
        await fail("protocol_error", "Duplicate hello");
        return;
      }
      const tunnelName = msg.tunnel;
      const deviceId = msg.deviceId;
      const publicKeyB64 = msg.publicKeyB64;
      const enrollmentCode = msg.enrollmentCode;
      if (
        msg.v !== 1 ||
        typeof tunnelName !== "string" ||
        typeof deviceId !== "string" ||
        typeof publicKeyB64 !== "string"
      ) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      // Re-read the latest config so freshly minted codes and revocations apply immediately.
      this.reloadConfig();
      const tunnel = findTunnel(this.config, tunnelName);
      if (!tunnel) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      let publicKey: Uint8Array;
      try {
        publicKey = verifyDeviceKey(publicKeyB64);
      } catch {
        await fail("auth_failed", "authentication failed");
        return;
      }
      // The device id is always derived from the key, never chosen by the
      // client: it is what `devices`, `revoke` and `audit` print.
      if (deviceId !== deviceIdFromPublicKey(publicKey)) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      const existing = tunnel.devices.find((d) => d.deviceId === deviceId);
      if (typeof enrollmentCode === "string" && enrollmentCode.length > 0) {
        const codeHash = enrollmentCodeHash(enrollmentCode);
        const record = tunnel.enrollmentCodes.find(
          (c) => c.hashHex === codeHash && Date.parse(c.expiresAt) > Date.now(),
        );
        if (existing && existing.publicKeyB64 !== publicKeyB64) {
          await fail("auth_failed", "authentication failed");
          return;
        }
        // A device that already enrolled may reuse a saved link, its own (code
        // consumed) or a newer one minted for someone else: it proves its key
        // below and must not spend that other code.
        const enrolling = Boolean(record) && !existing;
        pending = {
          nonce: randomBytes(32),
          tunnel: tunnelName,
          deviceId,
          publicKey,
          enrolling,
          ...(enrolling ? { codeHash } : {}),
          expiresAt: Date.now() + AUTH_TIMEOUT_MS,
        };
      } else if (existing) {
        if (existing.publicKeyB64 !== publicKeyB64) {
          await fail("auth_failed", "authentication failed");
          return;
        }
        pending = {
          nonce: randomBytes(32),
          tunnel: tunnelName,
          deviceId,
          publicKey,
          enrolling: false,
          expiresAt: Date.now() + AUTH_TIMEOUT_MS,
        };
      } else {
        await fail("auth_failed", "authentication failed");
        return;
      }
      if (admissionTimer) clearTimeout(admissionTimer);
      admissionTimer = setTimeout(() => {
        this.logger.warn("Auth timed out", { connectionId: conn.connectionId });
        closeAll(1008, "authentication timeout");
      }, AUTH_TIMEOUT_MS);
      admissionTimer.unref?.();
      await sendJson({
        type: "voidwire_challenge",
        v: 1,
        nonce: bytesToBase64Url(pending.nonce),
      });
    };

    const handleAuth = async (msg: Record<string, unknown>) => {
      if (!pending) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      const p = pending;
      pending = null;
      if (
        msg.v !== 1 ||
        typeof msg.signature !== "string" ||
        typeof msg.nonce !== "string" ||
        msg.nonce !== bytesToBase64Url(p.nonce) ||
        Date.now() > p.expiresAt
      ) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      const ok = verifyAuth(
        {
          serverStaticPublicKey: this.identity.keyPair.publicKey,
          tunnel: p.tunnel,
          nonce: p.nonce,
          devicePublicKey: p.publicKey,
        },
        msg.signature,
      );
      if (!ok) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      if (p.enrolling) {
        // Single use: consume the code and pin the device key in one locked
        // write against the latest saved state, so a concurrent `voidwire
        // link` or `revoke` can't be undone and the code can't be spent twice.
        const record = consumeEnrollmentCode(this.home, p.tunnel, p.codeHash!, {
          deviceId: p.deviceId,
          publicKeyB64: bytesToBase64(p.publicKey),
          addedAt: new Date().toISOString(),
        });
        if (!record) {
          await fail("auth_failed", "authentication failed");
          return;
        }
        appendAudit(this.home, {
          event: "device_enrolled",
          tunnel: p.tunnel,
          deviceId: p.deviceId,
          detail: record.label ?? null,
        });
        this.logger.info("Enrolled new device", { tunnel: p.tunnel, deviceId: p.deviceId });
      }
      this.reloadConfig();
      const tunnel = findTunnel(this.config, p.tunnel);
      if (
        !tunnel ||
        !tunnel.devices.some(
          (d) => d.deviceId === p.deviceId && d.publicKeyB64 === bytesToBase64(p.publicKey),
        )
      ) {
        await fail("auth_failed", "authentication failed");
        return;
      }
      authenticated = true;
      // Only now does the revocation sweep watch this connection: a device that
      // is still enrolling isn't pinned yet and must not look revoked.
      conn.tunnel = p.tunnel;
      conn.deviceId = p.deviceId;
      if (admissionTimer) clearTimeout(admissionTimer);
      admissionTimer = null;

      await sendJson({
        type: "voidwire_ready",
        v: 1,
        tunnel: p.tunnel,
        ...DEFAULT_LIMITS,
      });

      const target = { host: tunnel.targetHost, port: tunnel.targetPort };
      session = new TunnelSession({
        ws: sessionChannel,
        target,
        logger: this.logger,
        ...(tunnel.bandwidthBps ? { buckets: this.bandwidthFor(p.tunnel, tunnel.bandwidthBps)! } : {}),
        onClose: () => {
          conn.close();
        },
      });
      this.logger.info("Tunnel session established", {
        connectionId: conn.connectionId,
        tunnel: p.tunnel,
        deviceId: p.deviceId,
      });
    };

    const handleAppMessage = async (data: string | ArrayBuffer): Promise<void> => {
      if (authenticated) return;
      if (typeof data !== "string") {
        await fail("protocol_error", "Expected text handshake message");
        return;
      }
      const msg = parseJsonMessage(data);
      if (!msg) {
        await fail("protocol_error", "Invalid handshake message");
        return;
      }
      if (msg.type === "voidwire_hello") {
        await handleHello(msg);
        return;
      }
      if (msg.type === "voidwire_auth") {
        await handleAuth(msg);
        return;
      }
      await fail("protocol_error", "Unexpected handshake message");
    };

    // Handshake messages arrive before the peer is authenticated: a bug in
    // admission must close this one connection, never reject into an
    // unhandled rejection that takes the whole daemon down.
    const messageHandler = (data: string | ArrayBuffer): void => {
      handleAppMessage(data).catch((error: unknown) => {
        this.logger.warn("Admission failed unexpectedly; closing connection", {
          connectionId: conn.connectionId,
          err: String(error),
        });
        void fail("auth_failed", "authentication failed").catch(() => conn.close());
      });
    };

    try {
      channel = await openDaemonSecureChannel(transport, {
        daemonKeyPair: this.identity.keyPair,
        minimumMode: "protected",
        events: {
          onopen: () => {
            clearTimeout(handshakeTimer);
            this.logger.info("Protected channel open; awaiting tunnel hello", {
              connectionId: conn.connectionId,
            });
            admissionTimer = setTimeout(() => {
              this.logger.warn("Admission timed out", { connectionId: conn.connectionId });
              closeAll(1008, "admission timeout");
            }, ADMISSION_TIMEOUT_MS);
            admissionTimer.unref?.();
          },
          onmessage: (data) => {
            if (session) {
              if (typeof data === "string") {
                session.close(1002, "Expected binary tunnel frame");
                return;
              }
              emit("message", data, true);
              return;
            }
            messageHandler(data);
          },
          onclose: (code, reason) => {
            if (admissionTimer) clearTimeout(admissionTimer);
            admissionTimer = null;
            if (session) {
              emit("close");
            } else {
              conn.close();
            }
            void code;
            void reason;
          },
          onerror: (error) => {
            this.logger.warn("Secure channel error", {
              connectionId: conn.connectionId,
              err: error.message,
            });
          },
        },
      });
      conn.channel = channel;
    } catch (error) {
      this.logger.warn("Protected channel handshake failed", {
        connectionId: conn.connectionId,
        err: String(error),
      });
      conn.close();
    }
  }
}
