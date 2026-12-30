/**
 * Portable (browser or Node) voidwire client: opens one relay data socket,
 * runs the protected Noise NK channel pinned to the server's static key, then
 * authenticates this device with an Ed25519 challenge-response.
 */
import {
  openClientSecureChannel,
  type SecureChannel,
  type Transport as SecureTransport,
  type TransportMessage,
} from "@getpaseo/relay/e2ee";
import {
  parseJsonMessage,
  parseTunnelLimits,
  signAuth,
  type TunnelLimits,
} from "../protocol/messages.js";
import type { TunnelOffer } from "../protocol/offer.js";
import { TunnelHandshakeError, TunnelIdentityError } from "../shared/errors.js";
import { base64ToBytes, base64UrlToBytes, toUint8Array } from "../shared/encoding.js";
import { buildRelayUrl } from "./relay-url.js";
import { CongestionMonitor } from "../shared/congestion.js";
import type { TunnelWireConnection } from "./wire.js";

/** Minimal WebSocket surface shared by browser WebSocket and the `ws` package. */
export interface TunnelSocket {
  binaryType: string;
  readyState: number;
  send(data: string | ArrayBuffer | Uint8Array): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, listener: (event: any) => void): void;
  removeEventListener?(type: string, listener: (event: any) => void): void;
}

export interface DeviceCredentials {
  deviceId: string;
  publicKeyB64: string;
  secretKey: Uint8Array;
}

export interface OpenTunnelWireOptions {
  device: DeviceCredentials;
  /** Required in Node unless a global WebSocket exists; receives the relay URL. */
  createSocket?: (url: string) => TunnelSocket;
  timeoutMs?: number;
  /** Send-buffer high-water mark in bytes; producers pause above it (default 4 MiB). */
  sendHighWaterBytes?: number;
  /** Send-buffer low-water mark in bytes; paused producers resume below it (default 1 MiB). */
  sendLowWaterBytes?: number;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const OPEN_STATE = 1;

function toArrayBuffer(data: unknown): ArrayBuffer | null {
  if (data instanceof ArrayBuffer) return data;
  const bytes = toUint8Array(data);
  if (!bytes) return null;
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function defaultCreateSocket(url: string): TunnelSocket {
  const Ctor = (globalThis as { WebSocket?: new (url: string) => TunnelSocket }).WebSocket;
  if (!Ctor) {
    throw new Error(
      "No global WebSocket in this runtime; pass createSocket (Node: import { WebSocket } from 'ws')",
    );
  }
  return new Ctor(url);
}

export function openTunnelWire(
  offer: TunnelOffer,
  options: OpenTunnelWireOptions,
): Promise<TunnelWireConnection> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const createSocket = options.createSocket ?? defaultCreateSocket;
  const url = buildRelayUrl({
    endpoint: offer.relay.endpoint,
    useTls: offer.relay.useTls,
    serverId: offer.serverId,
    role: "client",
  });

  return new Promise<TunnelWireConnection>((resolve, reject) => {
    let socket: TunnelSocket;
    try {
      socket = createSocket(url);
    } catch (error) {
      reject(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    socket.binaryType = "arraybuffer";

    // Browser WebSocket and `ws` both expose bufferedAmount as a number.
    const congestion = new CongestionMonitor(
      () => (socket as { bufferedAmount?: number }).bufferedAmount ?? 0,
      {
        ...(options.sendHighWaterBytes !== undefined ? { highWaterBytes: options.sendHighWaterBytes } : {}),
        ...(options.sendLowWaterBytes !== undefined ? { lowWaterBytes: options.sendLowWaterBytes } : {}),
      },
    );

    let channel: SecureChannel | null = null;
    let settled = false;
    let closed = false;
    let stage: "connecting" | "channel" | "hello" | "challenge" | "ready" = "connecting";
    const binaryListeners = new Set<(bytes: Uint8Array) => void>();
    const closeListeners = new Set<(error?: Error) => void>();
    let timer: ReturnType<typeof setTimeout> | undefined;

    const arm = (ms: number, message: string) => {
      clearTimeout(timer);
      timer = setTimeout(() => fail(new TunnelHandshakeError("timeout", message)), ms);
      timer.unref?.();
    };

    const cleanup = () => {
      clearTimeout(timer);
      timer = undefined;
    };

    const finishClose = (error?: Error) => {
      if (closed) return;
      closed = true;
      cleanup();
      congestion.dispose();
      try {
        socket.close(1000, "closed");
      } catch {
        // ignore
      }
      for (const listener of closeListeners) listener(error);
      closeListeners.clear();
      binaryListeners.clear();
    };

    const fail = (error: Error) => {
      if (settled) {
        finishClose(error);
        return;
      }
      settled = true;
      cleanup();
      try {
        channel?.close(4000, "handshake failed");
      } catch {
        // ignore
      }
      try {
        socket.close(4000, "handshake failed");
      } catch {
        // ignore
      }
      reject(error);
    };

    const transport: SecureTransport = {
      send: (data) => {
        socket.send(data);
        congestion.notifySent();
      },
      close: (code, reason) => {
        try {
          socket.close(code, reason);
        } catch {
          // ignore
        }
      },
      onmessage: null,
      onclose: null,
      onerror: null,
    };

    const makeWire = (limits: TunnelLimits): TunnelWireConnection => ({
      ready: limits,
      sendBinary: async (bytes) => {
        if (closed) throw new Error("Tunnel wire is closed");
        if (!channel?.isOpen()) throw new Error("Tunnel wire is not open");
        // High-water backpressure: wait for the socket send buffer to drain first.
        congestion.sample();
        await congestion.waitWritable();
        if (closed) throw new Error("Tunnel wire is closed");
        const copy = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        await channel.send(copy as ArrayBuffer);
        congestion.notifySent();
      },
      isCongested: () => congestion.isCongested,
      bufferedAmount: () => congestion.buffered,
      onWritable: (handler) => congestion.onWritable(handler),
      onBinary: (handler) => {
        binaryListeners.add(handler);
        return () => binaryListeners.delete(handler);
      },
      onClose: (handler) => {
        if (closed) {
          handler();
          return () => {};
        }
        closeListeners.add(handler);
        return () => closeListeners.delete(handler);
      },
      close: () => {
        try {
          channel?.close(1000, "closed");
        } catch {
          // ignore
        }
        finishClose();
      },
    });

    const sendHello = () => {
      stage = "hello";
      arm(timeoutMs, "Timed out waiting for voidwire_challenge");
      const hello = {
        type: "voidwire_hello",
        v: 1,
        tunnel: offer.tunnel,
        deviceId: options.device.deviceId,
        publicKeyB64: options.device.publicKeyB64,
        ...(offer.code ? { enrollmentCode: offer.code } : {}),
      };
      void channel!.send(JSON.stringify(hello)).catch((error: unknown) => fail(toError(error)));
    };

    const handleText = (text: string) => {
      const msg = parseJsonMessage(text);
      if (!msg) {
        fail(new TunnelHandshakeError("protocol_error", "Invalid handshake message from server"));
        return;
      }
      if (msg.type === "voidwire_error") {
        fail(
          new TunnelHandshakeError(
            typeof msg.code === "string" ? msg.code : "auth_failed",
            typeof msg.message === "string" ? msg.message : "authentication failed",
          ),
        );
        return;
      }
      if (msg.type === "voidwire_challenge" && stage === "hello") {
        if (msg.v !== 1 || typeof msg.nonce !== "string") {
          fail(new TunnelHandshakeError("protocol_error", "Invalid challenge"));
          return;
        }
        stage = "challenge";
        arm(timeoutMs, "Timed out waiting for voidwire_ready");
        let nonce: Uint8Array;
        try {
          nonce = base64UrlToBytes(msg.nonce);
        } catch {
          fail(new TunnelHandshakeError("protocol_error", "Invalid challenge nonce"));
          return;
        }
        const publicKey = base64ToBytes(options.device.publicKeyB64);
        if (!publicKey) {
          fail(new TunnelIdentityError("Invalid device public key"));
          return;
        }
        const serverStaticPublicKey = base64ToBytes(offer.serverPublicKeyB64);
        if (!serverStaticPublicKey) {
          fail(new TunnelIdentityError("Invalid server public key in offer"));
          return;
        }
        const signature = signAuth(
          {
            serverStaticPublicKey,
            tunnel: offer.tunnel,
            nonce,
            devicePublicKey: publicKey,
          },
          options.device.secretKey,
        );
        void channel!
          .send(JSON.stringify({ type: "voidwire_auth", v: 1, nonce: msg.nonce, signature }))
          .catch((error: unknown) => fail(toError(error)));
        return;
      }
      if (msg.type === "voidwire_ready" && stage === "challenge") {
        const limits = parseTunnelLimits(msg);
        if (msg.v !== 1 || msg.tunnel !== offer.tunnel || !limits) {
          fail(new TunnelHandshakeError("protocol_error", "Invalid voidwire_ready"));
          return;
        }
        stage = "ready";
        settled = true;
        cleanup();
        resolve(makeWire(limits));
        return;
      }
      fail(new TunnelHandshakeError("protocol_error", "Unexpected handshake message"));
    };

    socket.addEventListener("message", (event) => {
      const raw = event?.data;
      const isBinary = typeof raw !== "string";
      if (!channel) return;
      if (isBinary) {
        const buf = toArrayBuffer(raw);
        if (!buf) return;
        transport.onmessage?.({ data: buf, isBinary: true });
      } else {
        transport.onmessage?.({ data: raw as string, isBinary: false });
      }
    });
    socket.addEventListener("close", (event) => {
      const code = typeof event?.code === "number" ? event.code : 0;
      const reason = typeof event?.reason === "string" ? event.reason : "";
      transport.onclose?.(code, reason);
      if (!settled) {
        fail(
          new TunnelHandshakeError(
            "disconnected",
            "Relay connection closed during handshake (wrong server key or relay unavailable)",
          ),
        );
      } else {
        finishClose(new Error(`Relay connection closed (${code})`));
      }
    });
    socket.addEventListener("error", () => {
      transport.onerror?.(new Error("Relay WebSocket error"));
    });
    socket.addEventListener("open", () => {
      if (stage !== "connecting") return;
      stage = "channel";
      arm(timeoutMs, "Timed out during protected Noise handshake");
      void openClientSecureChannel(transport, {
        daemonPublicKeyB64: offer.serverPublicKeyB64,
        minimumMode: "protected",
        events: {
          onopen: () => {
            if (!channel) return;
            sendHello();
          },
          onmessage: (data) => {
            if (stage === "ready") {
              if (typeof data === "string") {
                fail(new TunnelHandshakeError("protocol_error", "Unexpected text frame"));
                return;
              }
              const bytes = toUint8Array(data);
              if (bytes) for (const listener of binaryListeners) listener(bytes);
              return;
            }
            if (typeof data !== "string") {
              fail(new TunnelHandshakeError("protocol_error", "Expected text handshake message"));
              return;
            }
            handleText(data);
          },
          onclose: (code, reason) => {
            if (!settled) {
              fail(
                new TunnelHandshakeError(
                  "disconnected",
                  `Protected channel closed during handshake (${code}${reason ? `: ${reason}` : ""})`,
                ),
              );
            } else {
              finishClose(new Error(`Tunnel channel closed (${code})`));
            }
          },
          onerror: () => {
            // A close event follows every fatal channel error; act there with the code.
          },
        },
      })
        .then((opened) => {
          channel = opened;
          if (stage === "connecting") return; // onopen fires from the channel
        })
        .catch((error: unknown) => fail(toError(error)));
    });
    // Bound the WebSocket upgrade too (Paseo arms this before open): a relay or
    // proxy that accepts TCP and never answers would otherwise hang forever,
    // and with it every local connection waiting for this tunnel.
    arm(timeoutMs, "Timed out connecting to the relay");
  });
}

function toError(value: unknown): Error {
  return value instanceof Error ? value : new Error(String(value));
}
