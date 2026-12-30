import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { connect as tcpConnect, type Socket } from "node:net";
import { listen } from "../src/client/listen.js";
import { openTunnelWire } from "../src/client/wire-client.js";
import { parseTunnelLink } from "../src/protocol/offer.js";
import { TunnelHandshakeError } from "../src/shared/errors.js";
import type { TunnelOffer } from "../src/protocol/offer.js";
import { startTcpTarget } from "./support/fake-channel.js";
import { startLocalRelay, type LocalRelay } from "./support/local-relay.js";
import { clientSocket, createServer, createServerHome, newDevice, sleep, waitForControl } from "./support/harness.js";

function within<T>(promise: Promise<T>, ms: number): Promise<T | "still pending"> {
  return Promise.race([promise, sleep(ms).then(() => "still pending" as const)]);
}

describe("openTunnelWire", () => {
  it("rejects after timeoutMs when the relay never answers the WebSocket upgrade", async () => {
    const blackhole = await startTcpTarget(() => {}); // accepts TCP, never speaks HTTP
    try {
      const offer: TunnelOffer = {
        v: 1,
        relay: { endpoint: `127.0.0.1:${blackhole.port}`, useTls: false },
        serverId: `rt-${"a".repeat(52)}`,
        serverPublicKeyB64: Buffer.alloc(32, 9).toString("base64"),
        tunnel: "web",
      };
      const started = Date.now();
      const result = await within(
        openTunnelWire(offer, { device: newDevice(), createSocket: clientSocket, timeoutMs: 500 }).then(
          () => "resolved",
          (error: unknown) => error,
        ),
        3_000,
      );
      expect(result).toBeInstanceOf(TunnelHandshakeError);
      expect((result as TunnelHandshakeError).code).toBe("timeout");
      expect(Date.now() - started).toBeLessThan(2_000);
    } finally {
      blackhole.server.close();
    }
  }, 10_000);
});

describe("listen().close()", () => {
  let relay: LocalRelay;
  let target: Awaited<ReturnType<typeof startTcpTarget>>;
  beforeAll(async () => {
    relay = await startLocalRelay();
    target = await startTcpTarget(() => {}); // an app that keeps connections open
  });
  afterAll(async () => {
    await relay.close();
    target.server.close();
  });

  async function setup() {
    const { home, mint, routeId } = createServerHome(relay, { targetPort: target.port });
    const server = createServer(home);
    server.start();
    await waitForControl(server);
    const listener = await listen(parseTunnelLink(mint().link), { device: newDevice(), createSocket: clientSocket });
    return { server, listener, routeId };
  }

  function localConnection(port: number): Promise<{ socket: Socket; closed: Promise<void> }> {
    return new Promise((resolve) => {
      const socket = tcpConnect({ host: "127.0.0.1", port }, () => resolve({ socket, closed }));
      socket.on("error", () => {});
      const closed = new Promise<void>((done) => socket.once("close", () => done()));
    });
  }

  // Ctrl-C in `voidwire connect` must exit while a browser still holds
  // a keep-alive connection.
  it("returns while a local connection is open, and closes that connection", async () => {
    const { server, listener, routeId } = await setup();
    try {
      const local = await localConnection(listener.port);
      while (listener.channelCount() === 0) await sleep(20);
      await sleep(200);
      expect(await within(listener.close(), 1_000)).not.toBe("still pending");
      expect(await within(local.closed, 1_000)).not.toBe("still pending");
      await sleep(300);
      expect(relay.serverDataSockets(routeId)).toBe(0);
    } finally {
      await server.stop();
    }
  }, 15_000);

  it("closes a tunnel that was still being opened when close() was called", async () => {
    const { server, listener, routeId } = await setup();
    try {
      const local = await localConnection(listener.port); // starts the handshake
      expect(await within(listener.close(), 1_000)).not.toBe("still pending");
      expect(await within(local.closed, 1_000)).not.toBe("still pending");
      await sleep(1_000);
      expect(listener.channelCount()).toBe(0);
      expect(relay.serverDataSockets(routeId)).toBe(0);
    } finally {
      await server.stop();
    }
  }, 15_000);
});

describe("listen() on Paseo's public relay", () => {
  // The link says relay.paseo.sh; the socket factory quietly sends everything to
  // a local relay instead, so this never touches Paseo's service.
  it("opens one relay channel however many were asked for", async () => {
    const relay = await startLocalRelay();
    const target = await startTcpTarget((socket) => socket.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
    const { home, mint } = createServerHome(relay, { targetPort: target.port });
    const server = createServer(home);
    server.start();
    const warnings: string[] = [];
    try {
      await waitForControl(server);
      const offer = { ...mint().offer, relay: { endpoint: "relay.paseo.sh:443", useTls: true } };
      const listener = await listen(offer, {
        device: newDevice(),
        channels: 4,
        createSocket: (url) => clientSocket(url.replace("wss://relay.paseo.sh/", `ws://${relay.endpoint}/`)),
        logger: { info: () => {}, warn: (message) => warnings.push(message) },
      });
      for (let i = 0; i < 3; i += 1) {
        await new Promise<void>((resolve) => {
          const socket = tcpConnect({ host: "127.0.0.1", port: listener.port }, () => socket.write("GET / HTTP/1.1\r\n\r\n"));
          socket.on("data", () => {});
          socket.on("close", () => resolve());
        });
      }
      await sleep(500);
      expect(listener.channelCount()).toBe(1);
      expect(warnings.join("\n")).toMatch(/Paseo/);
      await within(listener.close(), 1_000);
    } finally {
      await server.stop();
      await relay.close();
      target.server.close();
    }
  }, 15_000);
});
