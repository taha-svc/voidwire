import { createServer as createTcpServer, type Server, type Socket } from "node:net";
import {
  decodeNetworkTunnelFrame,
  encodeNetworkTunnelFrame,
  type NetworkTunnelFrame,
} from "@getpaseo/protocol/network-tunnel";
import type { TunnelChannelLike } from "../../src/server/tunnel-session.js";

/** Stands in for the authenticated secure channel: feed client frames, read server frames. */
export class FakeChannel implements TunnelChannelLike {
  readyState = 1;
  readonly sent: Uint8Array[] = [];
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  send = (data: string | Uint8Array | ArrayBuffer): void => {
    this.sent.push(data instanceof Uint8Array ? data.slice() : new Uint8Array(data as ArrayBuffer));
  };

  close = (): void => {
    this.readyState = 3;
  };

  on = (event: string, listener: (...args: unknown[]) => void): void => {
    let set = this.listeners.get(event);
    if (!set) this.listeners.set(event, (set = new Set()));
    set.add(listener);
  };

  feed(frame: NetworkTunnelFrame): void {
    for (const listener of this.listeners.get("message") ?? []) {
      listener(encodeNetworkTunnelFrame(frame), true);
    }
  }

  frames(): NetworkTunnelFrame[] {
    return this.sent.map((bytes) => decodeNetworkTunnelFrame(bytes) as NetworkTunnelFrame);
  }

  /** Connection-level credit (stream 0) the server has granted back so far. */
  connectionCreditGranted(): number {
    let total = 0;
    for (const frame of this.frames()) {
      if (frame.type === "window_update" && frame.streamId === 0) total += frame.creditBytes;
    }
    return total;
  }
}

export async function startTcpTarget(
  onConnection: (socket: Socket) => void,
): Promise<{ server: Server; port: number }> {
  const server = createTcpServer({ allowHalfOpen: true }, (socket) => {
    socket.on("error", () => {});
    onConnection(socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { server, port: (server.address() as { port: number }).port };
}
