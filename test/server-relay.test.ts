import { describe, expect, it } from "vitest";
import { createServer as createHttpServer, type IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket } from "ws";
import { loadOrCreateConfig, saveConfig } from "../src/server/config.js";
import type { VoidwireServerTimings } from "../src/server/server.js";
import { createServer, sleep, tempDir } from "./support/harness.js";

/**
 * A relay endpoint whose behaviour each test scripts: what happens on the
 * control upgrade, after it, and on data-socket upgrades.
 */
async function scriptedRelay(script: {
  onUpgrade?: (req: IncomingMessage, socket: Duplex) => boolean;
  onControl?: (ws: WebSocket) => void;
  autoPong?: boolean;
}) {
  const wss = new WebSocketServer({ noServer: true, autoPong: script.autoPong ?? true });
  const stats = { controlUpgrades: 0, dataUpgrades: new Map<string, number>() };
  const held: Duplex[] = [];
  const http = createHttpServer((_req, res) => res.writeHead(404).end());
  http.on("upgrade", (req, socket, head) => {
    socket.on("error", () => {});
    const url = new URL(req.url ?? "/", "http://relay");
    const connectionId = url.searchParams.get("connectionId");
    if (connectionId) stats.dataUpgrades.set(connectionId, (stats.dataUpgrades.get(connectionId) ?? 0) + 1);
    else stats.controlUpgrades += 1;
    if (script.onUpgrade?.(req, socket)) {
      held.push(socket);
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      if (!connectionId) script.onControl?.(ws);
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", () => resolve()));
  return {
    endpoint: `127.0.0.1:${(http.address() as { port: number }).port}`,
    stats,
    close: () => {
      for (const s of held) s.destroy();
      for (const c of wss.clients) c.terminate();
      http.close();
    },
  };
}

function serverOn(endpoint: string, timings: VoidwireServerTimings = {}) {
  const home = tempDir("voidwire-test-srv-");
  const config = loadOrCreateConfig(home);
  config.relay = { endpoint, useTls: false };
  saveConfig(config, home);
  return createServer(home, { timings });
}

describe("relay control socket", () => {
  // relay.paseo.sh sits behind Caddy, which answers 502/503 while the relay restarts.
  it.each([502, 503, 403])("keeps reconnecting when the upgrade is answered with %i", async (status) => {
    const relay = await scriptedRelay({
      onUpgrade: (_req, socket) => {
        socket.end(`HTTP/1.1 ${status} Nope\r\ncontent-length: 0\r\n\r\n`);
        return true;
      },
    });
    const server = serverOn(relay.endpoint);
    server.start();
    try {
      // Backoff is 0.5-1 s, then 1-2 s: at least three attempts fit in 4 s.
      await sleep(4_000);
      expect(relay.stats.controlUpgrades).toBeGreaterThanOrEqual(3);
    } finally {
      await server.stop();
      relay.close();
    }
  }, 10_000);

  it("reconnects when the relay accepts the control socket but never sends sync", async () => {
    const relay = await scriptedRelay({});
    const server = serverOn(relay.endpoint, { controlReadyTimeoutMs: 300 });
    server.start();
    try {
      await sleep(2_500);
      expect(relay.stats.controlUpgrades).toBeGreaterThanOrEqual(2);
    } finally {
      await server.stop();
      relay.close();
    }
  }, 10_000);

  it("reconnects when the relay stops answering pings (half-open socket)", async () => {
    const relay = await scriptedRelay({
      autoPong: false,
      onControl: (ws) => ws.send(JSON.stringify({ type: "sync", connectionIds: [] })),
    });
    const server = serverOn(relay.endpoint, { controlPingIntervalMs: 100, controlStaleTimeoutMs: 400 });
    server.start();
    try {
      await sleep(2_500);
      expect(relay.stats.controlUpgrades).toBeGreaterThanOrEqual(2);
    } finally {
      await server.stop();
      relay.close();
    }
  }, 10_000);

  it("keeps a control socket whose pongs keep arriving", async () => {
    const relay = await scriptedRelay({
      onControl: (ws) => ws.send(JSON.stringify({ type: "sync", connectionIds: [] })),
    });
    const server = serverOn(relay.endpoint, { controlPingIntervalMs: 100, controlStaleTimeoutMs: 400 });
    server.start();
    try {
      await sleep(1_500);
      expect(relay.stats.controlUpgrades).toBe(1);
      expect(server.relayControlsOpen).toBe(true);
    } finally {
      await server.stop();
      relay.close();
    }
  }, 10_000);
});

describe("relay data sockets", () => {
  it("gives up on a data socket whose upgrade hangs, so the next sync retries it", async () => {
    let control: WebSocket | null = null;
    const relay = await scriptedRelay({
      onUpgrade: (req) => new URL(req.url ?? "/", "http://relay").searchParams.has("connectionId"),
      onControl: (ws) => {
        control = ws;
        ws.send(JSON.stringify({ type: "connected", connectionId: "conn_1" }));
      },
    });
    const server = serverOn(relay.endpoint, { dataOpenTimeoutMs: 300 });
    server.start();
    try {
      await sleep(800);
      expect(relay.stats.dataUpgrades.get("conn_1")).toBe(1);
      control!.send(JSON.stringify({ type: "sync", connectionIds: ["conn_1"] }));
      await sleep(300);
      expect(relay.stats.dataUpgrades.get("conn_1")).toBe(2);
    } finally {
      await server.stop();
      relay.close();
    }
  }, 10_000);
});

describe("changing the relay", () => {
  it("moves a running server to the relay newly saved in its home", async () => {
    const { startLocalRelay } = await import("./support/local-relay.js");
    const { createServerHome, waitForControl } = await import("./support/harness.js");
    const { updateConfig } = await import("../src/server/config.js");
    const oldRelay = await startLocalRelay();
    const newRelay = await startLocalRelay();
    const { home, routeId } = createServerHome(oldRelay);
    const server = createServer(home);
    server.start();
    try {
      await waitForControl(server);
      expect(oldRelay.controlSockets(routeId)).toBe(1);
      updateConfig(home, (config) => {
        config.relay = { endpoint: newRelay.endpoint, useTls: false };
      });
      const deadline = Date.now() + 6_000;
      while (newRelay.controlSockets(routeId) === 0 && Date.now() < deadline) await sleep(50);
      expect(newRelay.controlSockets(routeId)).toBe(1);
      expect(oldRelay.controlSockets(routeId)).toBe(0);
    } finally {
      await server.stop();
      await oldRelay.close();
      await newRelay.close();
    }
  }, 15_000);
});
