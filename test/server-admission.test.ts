import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocket } from "ws";
import { openTunnelWire } from "../src/client/wire-client.js";
import { loadConfig } from "../src/server/config.js";
import { enrollmentCodeHash } from "../src/protocol/messages.js";
import { TunnelHandshakeError } from "../src/shared/errors.js";
import { startLocalRelay, type LocalRelay } from "./support/local-relay.js";
import { clientSocket, createServer, createServerHome, newDevice, sleep, waitForControl } from "./support/harness.js";

describe("server admission", () => {
  let relay: LocalRelay;
  beforeAll(async () => {
    relay = await startLocalRelay();
  });
  afterAll(async () => {
    await relay.close();
  });

  // Anyone holding an old link knows the route id and server key, so these
  // names reach the server before any authentication.
  it.each(["__proto__", "constructor", "hasOwnProperty"])(
    "answers a hello for tunnel %j with auth_failed and keeps serving",
    async (name) => {
      const { home, mint } = createServerHome(relay);
      const server = createServer(home);
      server.start();
      try {
        await waitForControl(server);
        const { code: _code, ...publicParts } = mint().offer;
        const error = await openTunnelWire(
          { ...publicParts, tunnel: name },
          { device: newDevice(), createSocket: clientSocket, timeoutMs: 3_000 },
        ).then(
          () => null,
          (e: unknown) => e,
        );
        expect(error).toBeInstanceOf(TunnelHandshakeError);
        expect((error as TunnelHandshakeError).code).toBe("auth_failed");

        const wire = await openTunnelWire(mint().offer, {
          device: newDevice(),
          createSocket: clientSocket,
          timeoutMs: 3_000,
        });
        expect(wire.ready.maxFramePayloadBytes).toBeGreaterThan(0);
        wire.close();
      } finally {
        await server.stop();
      }
    },
    15_000,
  );

  // A code minted for another device ("voidwire link --label phone") must
  // survive an already-enrolled device connecting with that link.
  it("lets an enrolled device use a newer link without using up its code", async () => {
    const { home, mint } = createServerHome(relay);
    const server = createServer(home);
    server.start();
    try {
      await waitForControl(server);
      const device = newDevice();
      (await openTunnelWire(mint().offer, { device, createSocket: clientSocket, timeoutMs: 3_000 })).close();
      const forPhone = mint();
      (await openTunnelWire(forPhone.offer, { device, createSocket: clientSocket, timeoutMs: 3_000 })).close();

      const web = loadConfig(home)!.tunnels.web!;
      expect(web.devices.map((d) => d.deviceId)).toEqual([device.deviceId]);
      expect(web.enrollmentCodes.map((c) => c.hashHex)).toEqual([enrollmentCodeHash(forPhone.code)]);
    } finally {
      await server.stop();
    }
  }, 15_000);

  // The id is what `devices`, `revoke` and `audit` show; a link holder must not
  // pick it ("ceo-laptop", terminal escape codes, another device's id).
  it("rejects a hello whose deviceId is not derived from its public key", async () => {
    const { home, mint } = createServerHome(relay);
    const server = createServer(home);
    server.start();
    try {
      await waitForControl(server);
      const real = newDevice();
      const error = await openTunnelWire(mint().offer, {
        device: { ...real, deviceId: "ceo-laptop" },
        createSocket: clientSocket,
        timeoutMs: 3_000,
      }).then(
        () => null,
        (e: unknown) => e,
      );
      expect((error as TunnelHandshakeError | null)?.code).toBe("auth_failed");
      const web = loadConfig(home)!.tunnels.web!;
      expect(web.devices).toEqual([]);
      expect(web.enrollmentCodes).toHaveLength(1);

      const wire = await openTunnelWire(mint().offer, { device: real, createSocket: clientSocket, timeoutMs: 3_000 });
      wire.close();
      expect(loadConfig(home)!.tunnels.web!.devices.map((d) => d.deviceId)).toEqual([real.deviceId]);
    } finally {
      await server.stop();
    }
  }, 15_000);
});

describe("server admission: connections that never authenticate", () => {
  let relay: LocalRelay;
  beforeAll(async () => {
    relay = await startLocalRelay();
  });
  afterAll(async () => {
    await relay.close();
  });

  /** A relay client that connects to the route and then says nothing. */
  async function silentClient(routeId: string): Promise<WebSocket> {
    const ws = new WebSocket(`ws://${relay.endpoint}/ws?serverId=${routeId}&role=client&v=2`);
    ws.on("error", () => {});
    await new Promise((resolve) => ws.once("open", resolve));
    return ws;
  }

  const closed = (ws: WebSocket) => ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING;

  it("closes a relay connection that never starts the encrypted handshake", async () => {
    const { home, routeId } = createServerHome(relay);
    const server = createServer(home, { timings: { handshakeTimeoutMs: 500 } });
    server.start();
    const idle = await (async () => {
      await waitForControl(server);
      return silentClient(routeId);
    })();
    try {
      await sleep(300);
      expect(relay.serverDataSockets(routeId)).toBe(1);
      await sleep(1_000);
      expect(relay.serverDataSockets(routeId)).toBe(0);
      expect(closed(idle)).toBe(true);
    } finally {
      idle.terminate();
      await server.stop();
    }
  }, 10_000);

  it("caps pending connections by dropping the oldest, so a real client still gets in", async () => {
    const { home, mint, routeId } = createServerHome(relay);
    const server = createServer(home, { maxPendingAdmissions: 2 });
    server.start();
    const idle: WebSocket[] = [];
    try {
      await waitForControl(server);
      for (let i = 0; i < 3; i += 1) {
        idle.push(await silentClient(routeId));
        await sleep(150);
      }
      await sleep(300);
      expect(relay.serverDataSockets(routeId)).toBe(2);
      expect(idle.map(closed)).toEqual([true, false, false]);

      const wire = await openTunnelWire(mint().offer, { device: newDevice(), createSocket: clientSocket, timeoutMs: 3_000 });
      wire.close();
    } finally {
      for (const ws of idle) ws.terminate();
      await server.stop();
    }
  }, 15_000);
});

describe("server admission over a slow relay", () => {
  // ~1.1 s server -> client latency makes the hello -> auth window longer than
  // one 2 s revocation sweep, so every enrollment straddles a sweep.
  it("does not treat a device that is still enrolling as revoked", async () => {
    const slow = await startLocalRelay({ serverToClientDelayMs: 1_100 });
    const { home, mint } = createServerHome(slow);
    const server = createServer(home);
    server.start();
    try {
      await waitForControl(server);
      for (let i = 0; i < 3; i += 1) {
        const wire = await openTunnelWire(mint().offer, { device: newDevice(), createSocket: clientSocket, timeoutMs: 8_000 });
        wire.close();
      }
      expect(loadConfig(home)!.tunnels.web!.devices).toHaveLength(3);
    } finally {
      await server.stop();
      await slow.close();
    }
  }, 60_000);
});
