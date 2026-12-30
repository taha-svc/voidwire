import { createServer, type Server, type Socket } from "node:net";
import type { TunnelOffer } from "../protocol/offer.js";
import { isPaseoRelay } from "../protocol/relay.js";
import { openTunnelWire, type DeviceCredentials, type OpenTunnelWireOptions } from "./wire-client.js";
import { TunnelMuxClient } from "./tunnel-mux.js";
import type { TunnelWireConnection } from "./wire.js";

export const MAX_CHANNELS = 8;

export interface ListenOptions extends Omit<OpenTunnelWireOptions, "device"> {
  /** Where the local app connects. Loopback only unless explicitly overridden. */
  localHost?: string;
  /** 0 asks the OS for a free port. */
  localPort?: number;
  device: DeviceCredentials;
  /**
   * Relay data channels to spread streams across (1-8, default 1). Each channel is
   * its own relay connection with its own Noise NK + Ed25519 handshake. Channels
   * open lazily: the first local connection opens one and warms the rest in the
   * background; streams are then placed on the least-loaded channel. Links on
   * Paseo's public relay always get one channel.
   */
  channels?: number;
  logger?: {
    info(message: string, meta?: Record<string, unknown>): void;
    warn(message: string, meta?: Record<string, unknown>): void;
  };
}

export interface LocalListener {
  readonly host: string;
  readonly port: number;
  readonly activeConnections: () => number;
  /** Number of currently established relay channels. */
  readonly channelCount: () => number;
  close(): Promise<void>;
}

interface LiveTunnel {
  wire: TunnelWireConnection;
  mux: TunnelMuxClient;
}

/**
 * Binds a loopback TCP listener and lazily opens the relay tunnel on the first
 * local connection. A relay loss resets live sockets; the listener stays bound
 * and the next local connection opens a fresh Noise handshake.
 *
 * With `channels > 1`, streams are spread across several relay connections
 * (each authenticated separately) by least-loaded channel.
 */
export async function listen(offer: TunnelOffer, options: ListenOptions): Promise<LocalListener> {
  const host = options.localHost ?? "127.0.0.1";
  const logger = options.logger ?? { info: () => {}, warn: () => {} };
  const requestedChannels = Math.max(1, Math.min(MAX_CHANNELS, Math.floor(options.channels ?? 1)));
  // Paseo's public relay is a free service run for Paseo clients: one channel, never a fan-out.
  const maxChannels = isPaseoRelay(offer.relay) ? 1 : requestedChannels;
  if (maxChannels < requestedChannels) {
    logger.warn("Paseo's public relay: using 1 relay channel instead of the requested " + requestedChannels, {
      tunnel: offer.tunnel,
    });
  }
  let channels: LiveTunnel[] = [];
  let inFlight: Promise<LiveTunnel>[] = [];
  let active = 0;
  let closed = false;
  const sockets = new Set<Socket>();

  const openChannel = (): Promise<LiveTunnel> => {
    const opening = openTunnelWire(offer, { ...options, device: options.device })
      .then((wire) => {
        if (closed) {
          // close() ran while this handshake was in flight.
          wire.close();
          throw new Error("Listener closed");
        }
        const mux = new TunnelMuxClient(wire);
        const live: LiveTunnel = { wire, mux };
        channels = [...channels, live];
        mux.onClose(() => {
          channels = channels.filter((c) => c !== live);
          logger.info("Tunnel channel closed", { tunnel: offer.tunnel, channels: channels.length });
        });
        logger.info("Tunnel connection established", {
          tunnel: offer.tunnel,
          channel: channels.length,
        });
        // When more channels were requested, warm the remaining ones in the
        // background now that the first handshake proved the relay reachable.
        // (`opening` is still counted in inFlight until its finally() runs.)
        let pending = inFlight.filter((p) => p !== opening).length;
        while (channels.length + pending < maxChannels) {
          const warming = openChannel();
          pending += 1;
          warming.catch((error: unknown) => {
            logger.warn("Extra tunnel channel failed", {
              tunnel: offer.tunnel,
              err: error instanceof Error ? error.message : String(error),
            });
          });
        }
        return live;
      })
      .finally(() => {
        inFlight = inFlight.filter((p) => p !== opening);
      });
    inFlight = [...inFlight, opening];
    return opening;
  };

  const pickChannel = (): LiveTunnel | null => {
    let best: LiveTunnel | null = null;
    for (const candidate of channels) {
      if (candidate.mux.isClosed()) continue;
      if (!best || candidate.mux.activeStreamCount < best.mux.activeStreamCount) best = candidate;
    }
    return best;
  };

  const getTunnel = async (): Promise<LiveTunnel> => {
    const best = pickChannel();
    if (!best) {
      // Nothing established yet: share one in-flight handshake between waiting sockets.
      return inFlight[0] ?? openChannel();
    }
    if (
      best.mux.activeStreamCount >= 1 &&
      channels.length + inFlight.length < maxChannels
    ) {
      // Every channel is busy: warm an additional channel in the background for
      // the next connection while this one uses the least-loaded channel now.
      const extra = openChannel();
      extra.catch((error: unknown) => {
        logger.warn("Extra tunnel channel failed", {
          tunnel: offer.tunnel,
          err: error instanceof Error ? error.message : String(error),
        });
      });
    }
    return best;
  };

  const handleSocket = (socket: Socket): void => {
    if (closed) {
      socket.destroy();
      return;
    }
    active += 1;
    sockets.add(socket);
    socket.on("close", () => {
      active -= 1;
      sockets.delete(socket);
    });
    socket.on("error", () => {});
    void (async () => {
      let live: LiveTunnel;
      try {
        live = await getTunnel();
      } catch (error) {
        logger.warn("Tunnel connection failed", {
          tunnel: offer.tunnel,
          err: error instanceof Error ? error.message : String(error),
        });
        socket.destroy();
        return;
      }
      if (socket.destroyed || closed) {
        socket.destroy();
        return;
      }
      // Server ignores the host/port in Open and dials the fixed target of the
      // authenticated tunnel; send placeholders.
      let result;
      try {
        result = await live.mux.openStream({ host: "fixed", port: 1, socket });
      } catch (error) {
        logger.warn("Stream open failed", { err: error instanceof Error ? error.message : String(error) });
        socket.destroy();
        return;
      }
      if (!result.ok) {
        logger.warn("Stream open failed", { reason: result.reason, message: result.message });
        socket.destroy();
      }
    })();
  };

  const server: Server = createServer({ allowHalfOpen: true }, handleSocket);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.localPort ?? 0, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Listener did not bind a TCP address");
  const boundPort = address.port;

  return {
    host,
    port: boundPort,
    activeConnections: () => active,
    channelCount: () => channels.length,
    close: async () => {
      closed = true;
      // server.close() only calls back once every accepted socket has ended, so
      // close the tunnels and local sockets first instead of waiting on them.
      const stopped = new Promise<void>((resolve) => server.close(() => resolve()));
      const open = channels;
      channels = [];
      for (const live of open) {
        try {
          live.mux.close?.();
        } catch {
          // ignore
        }
        live.wire.close();
      }
      for (const socket of sockets) socket.destroy();
      await stopped;
    },
  };
}
