/*
 * Adapted from Paseo (https://github.com/getpaseo/paseo), file
 * packages/server/src/server/network-tunnel/internal/tunnel-session.ts (v0.22.4).
 * Copyright (c) 2025-present Mohamed Boudra. Licensed under the Apache License 2.0.
 *
 * Modified for voidwire by Taha Khan: the session always dials one fixed,
 * registered target (client-supplied host/port are ignored); it runs over a
 * secure-channel adapter instead of a WebSocket; it adds send-buffer
 * backpressure and per-tunnel bandwidth caps. See NOTICE.
 */
import { Socket } from "node:net";
import {
  decodeNetworkTunnelFrame,
  encodeNetworkTunnelFrame,
  NETWORK_TUNNEL_DEFAULT_INITIAL_CONNECTION_WINDOW_BYTES,
  NETWORK_TUNNEL_DEFAULT_INITIAL_STREAM_WINDOW_BYTES,
  NETWORK_TUNNEL_MAX_CONCURRENT_STREAMS,
  NETWORK_TUNNEL_MAX_DATA_PAYLOAD_BYTES,
  NetworkTunnelCloseReason,
  NetworkTunnelCodecError,
  type DecodedNetworkTunnelFrame,
  type NetworkTunnelFrame,
} from "@getpaseo/protocol/network-tunnel";
import { TokenBucket } from "../shared/rate-limit.js";

export interface SessionLogger {
  debug(message: string, meta?: Record<string, unknown>): void;
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
}

export const silentLogger: SessionLogger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
};

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const DEFAULT_IDLE_TIMEOUT_MS = 45_000;
const DEFAULT_IDLE_CHECK_INTERVAL_MS = 15_000;
const MAX_WINDOW_BYTES = 0x7fffffff;

export interface TunnelChannelLike {
  readonly readyState: number;
  send: (data: string | Uint8Array | ArrayBuffer) => void | Promise<void>;
  close: (code?: number, reason?: string) => void;
  on: (event: "message" | "close" | "error", listener: (...args: unknown[]) => void) => void;
  /** True while the transport send buffer is above its high-water mark. */
  isCongested?: () => boolean;
  /** Fired when the transport send buffer drains below its low-water mark. */
  onWritable?: (listener: () => void) => () => void;
}

export interface SharedBandwidth {
  outbound: TokenBucket;
  inbound: TokenBucket;
}

export interface TunnelSessionOptions {
  ws: TunnelChannelLike;
  /** Fixed target the authenticated tunnel always dials; client-supplied host/port are ignored. */
  target: { host: string; port: number };
  logger?: SessionLogger;
  maxConcurrentStreams?: number;
  maxFramePayloadBytes?: number;
  initialStreamWindowBytes?: number;
  initialConnectionWindowBytes?: number;
  connectTimeoutMs?: number;
  idleTimeoutMs?: number;
  idleCheckIntervalMs?: number;
  /** Per-direction bandwidth cap in bytes/second; 0/undefined = uncapped. */
  bandwidthBps?: number;
  /**
   * Token buckets to draw from instead of private ones made from bandwidthBps.
   * Pass the same pair to every session of a tunnel so the cap is per tunnel,
   * not per relay connection.
   */
  buckets?: SharedBandwidth;
  onClose?: () => void;
}

interface TunnelStreamState {
  readonly streamId: number;
  state: "connecting" | "open" | "closed";
  socket: Socket | null;
  sendWindowBytes: number;
  recvWindowBytes: number;
  uncreditedRecvBytes: number;
  pendingDrainBytes: number;
  pendingOutboundChunks: Uint8Array[];
  pendingOutboundBytes: number;
  remoteEnded: boolean;
  remoteHalfCloseSent: boolean;
  clientHalfClosed: boolean;
  /** Client -> target bytes still waiting in inboundQueue for bandwidth tokens. */
  queuedInboundBytes: number;
  /** The client's half-close has been passed on to the target (socket.end()). */
  clientEndForwarded: boolean;
  tcpPaused: boolean;
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (Buffer.isBuffer(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (Array.isArray(data)) {
    const buffers: Buffer[] = [];
    for (const part of data) {
      if (Buffer.isBuffer(part)) {
        buffers.push(part);
      } else if (part instanceof ArrayBuffer) {
        buffers.push(Buffer.from(part));
      } else if (ArrayBuffer.isView(part)) {
        buffers.push(Buffer.from(part.buffer, part.byteOffset, part.byteLength));
      } else {
        return null;
      }
    }
    const merged = Buffer.concat(buffers);
    return new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength);
  }
  return null;
}

function mapErrnoToCloseReason(error: unknown): NetworkTunnelCloseReason {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  switch (code) {
    case "ECONNREFUSED":
      return NetworkTunnelCloseReason.ConnectRefused;
    case "EHOSTUNREACH":
    case "ENETUNREACH":
    case "EADDRNOTAVAIL":
      return NetworkTunnelCloseReason.HostUnreachable;
    case "ETIMEDOUT":
      return NetworkTunnelCloseReason.Timeout;
    case "ECONNRESET":
    case "EPIPE":
      return NetworkTunnelCloseReason.Reset;
    case "ENOTFOUND":
    case "EAI_AGAIN":
      return NetworkTunnelCloseReason.DnsFailed;
    default:
      return NetworkTunnelCloseReason.InternalError;
  }
}

export class TunnelSession {
  private readonly ws: TunnelChannelLike;
  private readonly logger: SessionLogger;
  private readonly maxConcurrentStreams: number;
  private readonly maxFramePayloadBytes: number;
  private readonly initialStreamWindowBytes: number;
  private readonly initialConnectionWindowBytes: number;
  private readonly streamWindowUpdateThreshold: number;
  private readonly connectionWindowUpdateThreshold: number;
  private readonly connectTimeoutMs: number;
  private readonly idleTimeoutMs: number;
  private readonly onCloseCallback: (() => void) | undefined;
  private readonly target: { host: string; port: number };
  private readonly outboundBucket: TokenBucket | null;
  private readonly inboundBucket: TokenBucket | null;
  private readonly unsubWritable: (() => void) | null;

  private readonly streams = new Map<number, TunnelStreamState>();
  private connectionSendWindowBytes: number;
  private connectionRecvWindowBytes: number;
  private uncreditedConnectionRecvBytes = 0;
  private lastInboundAt = Date.now();
  private idleTimer: ReturnType<typeof setInterval> | null = null;
  private rateTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly inboundQueue: { stream: TunnelStreamState; data: Uint8Array }[] = [];
  private closed = false;

  constructor(options: TunnelSessionOptions) {
    this.ws = options.ws;
    this.target = options.target;
    this.logger = options.logger ?? silentLogger;
    this.maxConcurrentStreams =
      options.maxConcurrentStreams ?? NETWORK_TUNNEL_MAX_CONCURRENT_STREAMS;
    this.maxFramePayloadBytes =
      options.maxFramePayloadBytes ?? NETWORK_TUNNEL_MAX_DATA_PAYLOAD_BYTES;
    this.initialStreamWindowBytes =
      options.initialStreamWindowBytes ?? NETWORK_TUNNEL_DEFAULT_INITIAL_STREAM_WINDOW_BYTES;
    this.initialConnectionWindowBytes =
      options.initialConnectionWindowBytes ??
      NETWORK_TUNNEL_DEFAULT_INITIAL_CONNECTION_WINDOW_BYTES;
    this.streamWindowUpdateThreshold = Math.max(1, Math.floor(this.initialStreamWindowBytes / 4));
    this.connectionWindowUpdateThreshold = Math.max(
      1,
      Math.floor(this.initialConnectionWindowBytes / 4),
    );
    this.connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    const idleCheckIntervalMs =
      options.idleCheckIntervalMs ??
      Math.min(DEFAULT_IDLE_CHECK_INTERVAL_MS, Math.max(10, Math.floor(this.idleTimeoutMs / 3)));
    this.onCloseCallback = options.onClose;

    const bandwidthBps = options.bandwidthBps ?? 0;
    this.outboundBucket = options.buckets?.outbound ?? (bandwidthBps > 0 ? new TokenBucket(bandwidthBps) : null);
    this.inboundBucket = options.buckets?.inbound ?? (bandwidthBps > 0 ? new TokenBucket(bandwidthBps) : null);
    // Send-buffer high-water backpressure: resume paused target sockets on drain.
    this.unsubWritable = this.ws.onWritable
      ? this.ws.onWritable(() => {
          if (this.closed) return;
          this.flushAllOutbound();
          this.pumpInbound();
        })
      : null;

    this.connectionSendWindowBytes = this.initialConnectionWindowBytes;
    this.connectionRecvWindowBytes = this.initialConnectionWindowBytes;

    this.bindSocket();

    if (!this.closed && this.idleTimeoutMs > 0) {
      this.idleTimer = setInterval(() => {
        if (this.closed) return;
        if (Date.now() - this.lastInboundAt >= this.idleTimeoutMs) {
          this.logger.warn("Closing idle network tunnel session after liveness timeout", { idleTimeoutMs: this.idleTimeoutMs });
          this.close(1001, "Tunnel liveness timeout");
        }
      }, idleCheckIntervalMs);
      this.idleTimer.unref?.();
    }
  }

  get activeStreamCount(): number {
    return this.streams.size;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  close(code = 1000, reason = "Tunnel closed"): void {
    if (this.closed) return;
    this.teardown();
    try {
      if (this.ws.readyState === 1) {
        this.ws.close(code, reason);
      }
    } catch {
      // ignore close errors on already-closing transport
    }
  }

  private bindSocket(): void {
    this.ws.on("message", (...args: unknown[]) => {
      if (this.closed) return;
      const data = args[0];
      const isBinary = args[1] === true;
      if (!isBinary) {
        this.logger.warn("Received non-binary frame on active tunnel socket; closing");
        this.close(1002, "Expected binary tunnel frame");
        return;
      }
      const bytes = toUint8Array(data);
      if (!bytes) {
        this.close(1002, "Invalid binary tunnel frame");
        return;
      }
      let frame: DecodedNetworkTunnelFrame;
      try {
        frame = decodeNetworkTunnelFrame(bytes);
      } catch (error) {
        const message =
          error instanceof NetworkTunnelCodecError ? error.message : "Invalid tunnel frame";
        this.logger.warn("Malformed tunnel frame; closing tunnel", { err: error });
        this.close(1002, message);
        return;
      }
      this.lastInboundAt = Date.now();
      this.handleFrame(frame);
    });

    this.ws.on("close", () => {
      this.teardown();
    });

    this.ws.on("error", (error: unknown) => {
      this.logger.warn("Tunnel channel error", { err: String(error) });
      this.teardown();
    });
  }

  private sendFrame(frame: NetworkTunnelFrame): boolean {
    if (this.closed || this.ws.readyState !== 1) return false;
    const encoded = encodeNetworkTunnelFrame(frame);
    try {
      const pending = this.ws.send(encoded);
      if (pending && typeof (pending as Promise<void>).then === "function") {
        void (pending as Promise<void>).catch((error: unknown) => {
          this.logger.warn("Tunnel send failed; closing session", { err: String(error) });
          this.teardown();
        });
      }
    } catch (error) {
      this.logger.warn("Tunnel send failed; closing session", { err: String(error) });
      this.teardown();
      return false;
    }
    return true;
  }

  private handleFrame(frame: DecodedNetworkTunnelFrame): void {
    switch (frame.type) {
      case "ping":
        this.sendFrame({ type: "pong", payload: frame.payload });
        return;

      case "pong":
        return;

      case "open":
        void this.handleOpen(frame.streamId, frame.host, frame.port);
        return;

      case "data":
        this.handleInboundData(frame.streamId, frame.data);
        return;

      case "window_update":
        this.handleWindowUpdate(frame.streamId, frame.creditBytes);
        return;

      case "half_close":
        this.handleClientHalfClose(frame.streamId);
        return;

      case "close":
        this.handleClientClose(frame.streamId);
        return;

      case "opened":
        // Client must never send Opened to daemon.
        this.close(1002, "Unexpected Opened frame from client");
        return;
    }
  }

  private async handleOpen(streamId: number, _host: string, _port: number): Promise<void> {
    if (this.closed) return;

    if (this.streams.has(streamId)) {
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.ProtocolError,
        message: `Duplicate streamId ${streamId}`,
      });
      return;
    }

    if (this.streams.size >= this.maxConcurrentStreams) {
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.StreamLimitExceeded,
        message: `Max concurrent streams (${this.maxConcurrentStreams}) exceeded`,
      });
      return;
    }

    // Reserve stream slot before async DNS resolution so burst Opens cannot bypass the cap.
    const stream: TunnelStreamState = {
      streamId,
      state: "connecting",
      socket: null,
      sendWindowBytes: this.initialStreamWindowBytes,
      recvWindowBytes: this.initialStreamWindowBytes,
      uncreditedRecvBytes: 0,
      pendingDrainBytes: 0,
      pendingOutboundChunks: [],
      pendingOutboundBytes: 0,
      remoteEnded: false,
      remoteHalfCloseSent: false,
      clientHalfClosed: false,
      queuedInboundBytes: 0,
      clientEndForwarded: false,
      tcpPaused: false,
    };
    this.streams.set(streamId, stream);

    try {
      const socket = await this.dialTarget(stream);
      if (this.isStreamInactive(stream)) {
        socket.destroy();
        return;
      }

      stream.state = "open";
      stream.socket = socket;
      socket.setNoDelay(true);
      this.attachTcpSocketHandlers(stream, socket);

      this.sendFrame({
        type: "opened",
        streamId,
        initialWindowBytes: this.initialStreamWindowBytes,
      });
    } catch (error) {
      if (this.isStreamInactive(stream)) {
        return;
      }
      const reason = mapErrnoToCloseReason(error);
      const message = error instanceof Error ? error.message : String(error);
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId,
        reason,
        message,
      });
    }
  }

  private isStreamInactive(stream: TunnelStreamState): boolean {
    return this.closed || stream.state === "closed" || this.streams.get(stream.streamId) !== stream;
  }

  private dialTarget(stream: TunnelStreamState): Promise<Socket> {
    return new Promise((resolve, reject) => {
      const socket = new Socket({ allowHalfOpen: true });
      stream.socket = socket;
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        socket.destroy();
        const err = new Error(`TCP connect timed out after ${this.connectTimeoutMs}ms`) as NodeJS.ErrnoException;
        err.code = "ETIMEDOUT";
        reject(err);
      }, this.connectTimeoutMs);

      const finish = (cb: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.removeListener("connect", onConnect);
        socket.removeListener("error", onError);
        socket.removeListener("close", onClose);
        cb();
      };

      const onConnect = () => finish(() => resolve(socket));
      const onError = (err: Error) =>
        finish(() => {
          socket.destroy();
          reject(err);
        });
      const onClose = () =>
        finish(() => {
          reject(new Error("TCP socket closed before connect completed"));
        });

      socket.once("connect", onConnect);
      socket.once("error", onError);
      socket.once("close", onClose);
      socket.connect({ host: this.target.host, port: this.target.port });
    });
  }

  private attachTcpSocketHandlers(stream: TunnelStreamState, socket: Socket): void {
    socket.on("data", (chunk: Buffer) => {
      if (this.closed || stream.state !== "open") return;
      if (chunk.byteLength === 0) return;
      const bytes = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      stream.pendingOutboundChunks.push(bytes.slice());
      stream.pendingOutboundBytes += bytes.byteLength;
      this.flushStreamOutbound(stream);
    });

    socket.on("drain", () => {
      if (this.closed || stream.state !== "open") return;
      if (stream.pendingDrainBytes > 0) {
        const drained = stream.pendingDrainBytes;
        stream.pendingDrainBytes = 0;
        this.creditInboundConsumed(stream, drained);
      }
    });

    socket.on("end", () => {
      if (this.closed || stream.state !== "open") return;
      stream.remoteEnded = true;
      this.flushStreamOutbound(stream);
    });

    socket.on("error", (error: Error) => {
      if (this.closed || stream.state === "closed") return;
      const reason = mapErrnoToCloseReason(error);
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId: stream.streamId,
        reason,
        message: error.message,
      });
    });

    socket.on("close", (hadError: boolean) => {
      if (this.closed || stream.state === "closed") return;
      if (!hadError && stream.remoteEnded && stream.pendingOutboundBytes > 0) {
        // TCP FIN arrived; keep draining buffered outbound chunks until credit lets us flush them.
        return;
      }
      const reason = hadError
        ? NetworkTunnelCloseReason.Reset
        : NetworkTunnelCloseReason.RemoteClosed;
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId: stream.streamId,
        reason,
      });
    });
  }

  private flushStreamOutbound(stream: TunnelStreamState): void {
    if (this.closed || stream.state !== "open") return;

    while (
      stream.pendingOutboundChunks.length > 0 &&
      stream.sendWindowBytes > 0 &&
      this.connectionSendWindowBytes > 0
    ) {
      // High-water backpressure on the relay socket: pause the target socket
      // until the transport drains (resumed from onWritable -> flushAllOutbound).
      if (this.ws.isCongested?.()) {
        this.pauseStreamSocket(stream);
        return;
      }
      let budget = Math.min(
        this.maxFramePayloadBytes,
        stream.sendWindowBytes,
        this.connectionSendWindowBytes,
      );
      if (this.outboundBucket) {
        // Bandwidth cap (target -> client): only send what the token bucket allows.
        const affordable = Math.min(budget, this.outboundBucket.available());
        if (affordable <= 0) {
          this.pauseStreamSocket(stream);
          this.scheduleRateRetry(this.outboundBucket.msUntil(Math.min(budget, this.outboundBucket.burstBytes)));
          return;
        }
        budget = affordable;
      }
      const head = stream.pendingOutboundChunks[0]!;
      let slice: Uint8Array;
      if (head.byteLength <= budget) {
        slice = head;
        stream.pendingOutboundChunks.shift();
      } else {
        slice = head.subarray(0, budget);
        stream.pendingOutboundChunks[0] = head.subarray(budget);
      }
      if (this.outboundBucket) this.outboundBucket.take(slice.byteLength);
      stream.pendingOutboundBytes -= slice.byteLength;
      stream.sendWindowBytes -= slice.byteLength;
      this.connectionSendWindowBytes -= slice.byteLength;

      if (!this.sendFrame({ type: "data", streamId: stream.streamId, data: slice })) {
        return;
      }
    }

    if (stream.pendingOutboundBytes > 0) {
      this.pauseStreamSocket(stream);
      return;
    }

    this.resumeStreamSocketIfReady(stream);
    this.maybeSendRemoteHalfClose(stream);
  }

  private pauseStreamSocket(stream: TunnelStreamState): void {
    if (!stream.tcpPaused && stream.socket && !stream.socket.destroyed) {
      stream.tcpPaused = true;
      stream.socket.pause();
    }
  }

  private resumeStreamSocketIfReady(stream: TunnelStreamState): void {
    const hasCredit = stream.sendWindowBytes > 0 && this.connectionSendWindowBytes > 0;
    if (
      stream.tcpPaused &&
      !stream.remoteEnded &&
      hasCredit &&
      !this.ws.isCongested?.() &&
      stream.socket &&
      !stream.socket.destroyed
    ) {
      stream.tcpPaused = false;
      stream.socket.resume();
    }
  }

  private maybeSendRemoteHalfClose(stream: TunnelStreamState): void {
    // Deliver HalfClose only after all queued TCP data has been sent in order.
    if (stream.remoteEnded && !stream.remoteHalfCloseSent) {
      stream.remoteHalfCloseSent = true;
      this.sendFrame({ type: "half_close", streamId: stream.streamId });
      if (stream.clientEndForwarded) {
        this.cleanupStream(stream);
      }
    }
  }

  private flushAllOutbound(): void {
    if (this.closed || this.connectionSendWindowBytes <= 0) return;
    // Iterate in insertion order; if connection window exhausts mid-way, remaining streams stay paused.
    for (const stream of Array.from(this.streams.values())) {
      if (this.closed) return;
      if (stream.state === "open") {
        this.flushStreamOutbound(stream);
      }
      if (this.connectionSendWindowBytes <= 0) break;
    }
  }

  private handleInboundData(streamId: number, data: Uint8Array): void {
    const stream = this.streams.get(streamId);
    if (!stream || stream.state !== "open" || !stream.socket) {
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.ProtocolError,
        message: `Data for unknown or unopened stream ${streamId}`,
      });
      return;
    }
    if (stream.clientHalfClosed) {
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.ProtocolError,
        message: `Data received after HalfClose on stream ${streamId}`,
      });
      return;
    }

    const len = data.byteLength;
    if (len > this.connectionRecvWindowBytes) {
      this.close(1008, "Connection receive window exceeded");
      return;
    }
    if (len > stream.recvWindowBytes) {
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.FlowControlError,
        message: `Stream ${streamId} receive window exceeded`,
      });
      return;
    }

    if (len === 0) return;

    stream.recvWindowBytes -= len;
    this.connectionRecvWindowBytes -= len;
    // Data is not credited back to the client until it is written to the target
    // socket, so bandwidth shaping here applies backpressure through the window.
    this.inboundQueue.push({ stream, data });
    stream.queuedInboundBytes += len;
    this.pumpInbound();
  }

  /** Write queued client -> target data as far as the bandwidth bucket allows. */
  private pumpInbound(): void {
    while (this.inboundQueue.length > 0 && !this.closed) {
      const item = this.inboundQueue[0]!;
      const { stream } = item;
      if (stream.state !== "open" || !stream.socket) {
        this.inboundQueue.shift();
        continue;
      }
      let chunk = item.data;
      if (this.inboundBucket) {
        const affordable = Math.min(chunk.byteLength, this.inboundBucket.available());
        if (affordable <= 0) {
          this.scheduleRateRetry(
            this.inboundBucket.msUntil(Math.min(chunk.byteLength, this.inboundBucket.burstBytes)),
          );
          return;
        }
        if (affordable < chunk.byteLength) {
          item.data = chunk.subarray(affordable);
          chunk = chunk.subarray(0, affordable);
        } else {
          this.inboundQueue.shift();
        }
        this.inboundBucket.take(chunk.byteLength);
      } else {
        this.inboundQueue.shift();
      }
      if (chunk.byteLength === 0) continue;
      stream.queuedInboundBytes -= chunk.byteLength;
      const accepted = stream.socket.write(chunk);
      if (accepted && stream.pendingDrainBytes === 0) {
        this.creditInboundConsumed(stream, chunk.byteLength);
      } else {
        stream.pendingDrainBytes += chunk.byteLength;
      }
      if (stream.queuedInboundBytes === 0) this.maybeForwardClientEnd(stream);
    }
  }

  private scheduleRateRetry(delayMs: number): void {
    if (this.closed || this.rateTimer) return;
    this.rateTimer = setTimeout(() => {
      this.rateTimer = null;
      if (this.closed) return;
      this.flushAllOutbound();
      this.pumpInbound();
    }, Math.max(1, Math.min(1000, Math.ceil(delayMs))));
    this.rateTimer.unref?.();
  }

  private creditInboundConsumed(stream: TunnelStreamState, bytes: number): void {
    stream.uncreditedRecvBytes += bytes;
    this.uncreditedConnectionRecvBytes += bytes;

    if (stream.state === "open" && stream.uncreditedRecvBytes >= this.streamWindowUpdateThreshold) {
      const grant = stream.uncreditedRecvBytes;
      stream.uncreditedRecvBytes = 0;
      stream.recvWindowBytes += grant;
      this.sendFrame({ type: "window_update", streamId: stream.streamId, creditBytes: grant });
    }

    this.maybeFlushConnectionRecvWindow();
  }

  private maybeFlushConnectionRecvWindow(): void {
    if (this.uncreditedConnectionRecvBytes >= this.connectionWindowUpdateThreshold) {
      const grant = this.uncreditedConnectionRecvBytes;
      this.uncreditedConnectionRecvBytes = 0;
      this.connectionRecvWindowBytes += grant;
      this.sendFrame({ type: "window_update", streamId: 0, creditBytes: grant });
    }
  }

  private handleWindowUpdate(streamId: number, creditBytes: number): void {
    if (streamId === 0) {
      if (this.connectionSendWindowBytes + creditBytes > MAX_WINDOW_BYTES) {
        this.close(1008, "Connection send window overflow");
        return;
      }
      this.connectionSendWindowBytes += creditBytes;
      this.flushAllOutbound();
      return;
    }

    const stream = this.streams.get(streamId);
    if (!stream || stream.state !== "open") {
      // Late window updates for an already-closed stream are harmless; ignore.
      return;
    }
    if (stream.sendWindowBytes + creditBytes > MAX_WINDOW_BYTES) {
      this.cleanupStream(stream);
      this.sendFrame({
        type: "close",
        streamId,
        reason: NetworkTunnelCloseReason.FlowControlError,
        message: `Stream ${streamId} send window overflow`,
      });
      return;
    }
    stream.sendWindowBytes += creditBytes;
    this.flushStreamOutbound(stream);
  }

  private handleClientHalfClose(streamId: number): void {
    const stream = this.streams.get(streamId);
    if (!stream || stream.state !== "open" || !stream.socket) {
      return;
    }
    if (stream.clientHalfClosed) return;
    stream.clientHalfClosed = true;
    this.maybeForwardClientEnd(stream);
  }

  /**
   * Pass the client's half-close to the target only once every byte the client
   * sent before it has been written. Under a bandwidth cap those bytes can still
   * be waiting in inboundQueue; ending first would turn them into a
   * write-after-end and reset the stream.
   */
  private maybeForwardClientEnd(stream: TunnelStreamState): void {
    if (!stream.clientHalfClosed || stream.clientEndForwarded || stream.queuedInboundBytes > 0) return;
    if (stream.state !== "open" || !stream.socket) return;
    stream.clientEndForwarded = true;
    stream.socket.end();
    if (stream.remoteHalfCloseSent) {
      this.cleanupStream(stream);
    }
  }

  private handleClientClose(streamId: number): void {
    const stream = this.streams.get(streamId);
    if (!stream) return;
    this.cleanupStream(stream);
  }

  private cleanupStream(stream: TunnelStreamState): void {
    if (stream.state === "closed") return;
    stream.state = "closed";
    this.streams.delete(stream.streamId);
    stream.pendingOutboundChunks.length = 0;
    stream.pendingOutboundBytes = 0;
    for (let i = this.inboundQueue.length - 1; i >= 0; i -= 1) {
      if (this.inboundQueue[i]!.stream === stream) this.inboundQueue.splice(i, 1);
    }

    // Never leak connection-level receive credit when a stream closes with
    // un-drained bytes: neither ones the target socket hasn't drained nor ones
    // still queued for bandwidth tokens. Leaked credit shrinks the window for
    // every stream until the whole channel stalls.
    const undelivered = stream.pendingDrainBytes + stream.queuedInboundBytes;
    stream.queuedInboundBytes = 0;
    if (undelivered > 0) {
      this.uncreditedConnectionRecvBytes += undelivered;
      stream.pendingDrainBytes = 0;
      if (!this.closed) {
        this.maybeFlushConnectionRecvWindow();
      }
    }

    const socket = stream.socket;
    stream.socket = null;
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
  }

  private teardown(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.idleTimer) {
      clearInterval(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.rateTimer) {
      clearTimeout(this.rateTimer);
      this.rateTimer = null;
    }
    this.unsubWritable?.();
    this.inboundQueue.length = 0;
    for (const stream of Array.from(this.streams.values())) {
      this.cleanupStream(stream);
    }
    this.streams.clear();
    this.onCloseCallback?.();
  }
}
