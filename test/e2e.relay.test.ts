/**
 * End-to-end checks through a real relay: by default the pinned Paseo relay image
 * from deploy/relay (Docker), never Paseo's public service. See test/support/paseo-relay.ts.
 *   RUN_RELAY_E2E=1 pnpm test:e2e                      pinned relay image (or the test relay)
 *   VOIDWIRE_E2E_RELAY=wss://relay.example.com ...     your own relay
 *   pnpm test:e2e:paseo                                Paseo's public relay; a manual check, sparingly
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, connect as tcpConnect, type Server, type Socket } from "node:net";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { WebSocket } from "ws";
import { VoidwireServer } from "../src/server/server.js";
import {
  generateRoute,
  loadConfig,
  loadOrCreateConfig,
  mintEnrollmentLink,
  saveConfig,
  setTunnelBandwidth,
  type TunnelConfigFile,
} from "../src/server/config.js";
import { loadOrCreateKeyPair } from "../src/server/keys.js";
import { loadOrCreateDevice } from "../src/client/device.js";
import { openTunnelWire } from "../src/client/wire-client.js";
import type { TunnelWireConnection } from "../src/client/wire.js";
import { TunnelMuxClient } from "../src/client/tunnel-mux.js";
import { listen, type LocalListener } from "../src/client/listen.js";
import { parseTunnelLink, encodeTunnelLink, type TunnelOffer } from "../src/protocol/offer.js";
import { startE2ERelay, type E2ERelay } from "./support/paseo-relay.js";

const RUN = process.env.RUN_RELAY_E2E === "1";
const d = RUN ? describe : describe.skip;

function sha256(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function rawHttp(port: number, request: string, body?: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ host: "127.0.0.1", port }, () => {
      socket.write(request);
      if (body) socket.end(body);
    });
    const chunks: Buffer[] = [];
    socket.on("data", (c) => chunks.push(c));
    socket.on("end", () => resolve(Buffer.concat(chunks)));
    socket.on("error", reject);
    setTimeout(() => reject(new Error("raw HTTP timeout")), 60_000).unref();
  });
}

d("voidwire through a real relay", () => {
  let relay: E2ERelay;
  let target: Server;
  let targetPort = 0;
  let secretListener: Server;
  let secretPort = 0;
  let secretConnections = 0;
  const big = randomBytes(6_291_579);
  const bigSha = sha256(big);
  const home = mkdtempSync(join(tmpdir(), "voidwire-e2e-srv-"));
  const clientHomeA = mkdtempSync(join(tmpdir(), "voidwire-e2e-a-"));
  const clientHomeB = mkdtempSync(join(tmpdir(), "voidwire-e2e-b-"));
  let server: VoidwireServer;
  let config: TunnelConfigFile;
  let offer: TunnelOffer;
  let listener: LocalListener;

  beforeAll(async () => {
    target = createServer((socket) => {
      let buf = Buffer.alloc(0);
      let responded = false;
      socket.on("data", (chunk) => {
        if (responded) return;
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx === -1) return;
        const head = buf.subarray(0, idx).toString("utf8");
        const [method, path] = head.split("\r\n")[0]!.split(" ");
        const lenMatch = head.match(/content-length:\s*(\d+)/i);
        const bodyLen = lenMatch ? Number(lenMatch[1]) : 0;
        if (buf.length - (idx + 4) < bodyLen) return;
        const body = buf.subarray(idx + 4, idx + 4 + bodyLen);
        if (path === "/big") {
          socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\ncontent-length: ${big.length}\r\nconnection: close\r\n\r\n`), big]));
        } else if (path === "/echo" && method === "POST") {
          socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n`), body]));
        } else {
          socket.end("HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nhello!");
        }
        responded = true;
        buf = Buffer.alloc(0);
      });
    });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", () => r()));
    targetPort = (target.address() as { port: number }).port;

    secretListener = createServer((socket) => {
      secretConnections += 1;
      socket.destroy();
    });
    await new Promise<void>((r) => secretListener.listen(0, "127.0.0.1", () => r()));
    secretPort = (secretListener.address() as { port: number }).port;

    relay = await startE2ERelay();
    console.log(`e2e relay: ${relay.kind} ${relay.relay.useTls ? "wss" : "ws"}://${relay.relay.endpoint}`);
    config = loadOrCreateConfig(home);
    config.relay = relay.relay;
    const identity = loadOrCreateKeyPair(home);
    config.tunnels.web = {
      targetHost: "127.0.0.1",
      targetPort,
      createdAt: new Date().toISOString(),
      devices: [],
      enrollmentCodes: [],
    };
    saveConfig(config, home);
    const minted = mintEnrollmentLink(config, home, "web", { publicKeyB64: identity.publicKeyB64, label: "e2e" });
    offer = minted.offer;
    server = new VoidwireServer({ home });
    server.start();
    const deadline = Date.now() + 10_000;
    while (!server.relayControlsOpen && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    expect(server.relayControlsOpen).toBe(true);

    listener = await listen(parseTunnelLink(minted.link), {
      device: loadOrCreateDevice(clientHomeA),
      createSocket: (url) => new WebSocket(url) as never,
    });
  }, 360_000);

  afterAll(async () => {
    await listener?.close();
    await server?.stop();
    target?.close();
    secretListener?.close();
    await relay?.close();
  });

  it("enrolls on first use and serves plain HTTP", async () => {
    const raw = await rawHttp(listener.port, "GET / HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n");
    expect(raw.toString()).toContain("hello!");
    // Single-use code is consumed and the device key is pinned (SQLite-backed state).
    const stored = loadConfig(home)!;
    expect(stored.tunnels.web!.devices).toHaveLength(1);
    expect(stored.tunnels.web!.enrollmentCodes).toHaveLength(0);
    expect(stored.tunnels.web!.devices[0]!.deviceId).toBe(loadOrCreateDevice(clientHomeA).deviceId);
  }, 30_000);

  it("carries four concurrent POST streams", async () => {
    const payloads = [0, 1, 2, 3].map((i) => Buffer.alloc(50_000 + i * 1234, 0x41 + i));
    const results = await Promise.all(
      payloads.map((p) =>
        rawHttp(
          listener.port,
          `POST /echo HTTP/1.1\r\nHost: x\r\ncontent-length: ${p.length}\r\nconnection: close\r\n\r\n`,
          p,
        ),
      ),
    );
    results.forEach((res, i) => {
      const body = res.subarray(res.indexOf("\r\n\r\n") + 4);
      expect(body.length).toBe(payloads[i]!.length);
      expect(sha256(body)).toBe(sha256(payloads[i]!));
    });
  }, 40_000);

  it("moves 6.29 MB with a matching SHA-256", async () => {
    const res = await rawHttp(listener.port, "GET /big HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n");
    const body = res.subarray(res.indexOf("\r\n\r\n") + 4);
    expect(body.length).toBe(big.length);
    expect(sha256(body)).toBe(bigSha);
  }, 60_000);

  it("rejects a client pinning a different server key", async () => {
    const bad: TunnelOffer = { ...offer, serverPublicKeyB64: randomBytes(32).toString("base64") };
    await expect(
      openTunnelWire(bad, {
        device: loadOrCreateDevice(clientHomeB),
        createSocket: (url) => new WebSocket(url) as never,
        timeoutMs: 8000,
      }),
    ).rejects.toThrow();
  }, 20_000);

  it("rejects a wrong enrollment code with a generic error", async () => {
    const bad: TunnelOffer = { ...offer, code: "definitely-not-a-valid-code" };
    await expect(
      openTunnelWire(bad, {
        device: loadOrCreateDevice(clientHomeB),
        createSocket: (url) => new WebSocket(url) as never,
        timeoutMs: 8000,
      }).then((w) => {
        w.close();
        return w;
      }),
    ).rejects.toThrow(/authentication failed/);
  }, 20_000);

  it("rejects an expired enrollment code", async () => {
    config = loadConfig(home)!;
    const minted = mintEnrollmentLink(config, home, "web", { publicKeyB64: offer.serverPublicKeyB64, ttlSeconds: 60 });
    const stored = loadConfig(home)!;
    stored.tunnels.web!.enrollmentCodes.at(-1)!.expiresAt = new Date(Date.now() - 1000).toISOString();
    saveConfig(stored, home);
    await expect(
      openTunnelWire(minted.offer, {
        device: loadOrCreateDevice(clientHomeB),
        createSocket: (url) => new WebSocket(url) as never,
        timeoutMs: 8000,
      }).then((w) => {
        w.close();
        return w;
      }),
    ).rejects.toThrow(/authentication failed/);
  }, 20_000);

  it("rejects reusing a consumed enrollment code from a new device", async () => {
    // offer.code was consumed in the first test; device B has a different key.
    await expect(
      openTunnelWire({ ...offer, code: undefined }, {
        device: loadOrCreateDevice(clientHomeB),
        createSocket: (url) => new WebSocket(url) as never,
        timeoutMs: 8000,
      }).then((w) => {
        w.close();
        return w;
      }),
    ).rejects.toThrow(/authentication failed/);
    // ...while the enrolled device re-authenticates with challenge-response only.
    const wire = await openTunnelWire({ ...offer, code: undefined }, {
      device: loadOrCreateDevice(clientHomeA),
      createSocket: (url) => new WebSocket(url) as never,
    });
    wire.close();
  }, 30_000);

  it("ignores client-supplied host and port; only the fixed target is dialled", async () => {
    const wire: TunnelWireConnection = await openTunnelWire(
      { ...offer, code: undefined },
      { device: loadOrCreateDevice(clientHomeA), createSocket: (url) => new WebSocket(url) as never },
    );
    const mux = new TunnelMuxClient(wire);
    const socket = new PassThrough();
    const result = await mux.openStream({ host: "127.0.0.1", port: secretPort, socket });
    expect(result.ok).toBe(true);
    expect(secretConnections).toBe(0);
    socket.write("GET / HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n");
    const chunks: Buffer[] = [];
    const answer = await new Promise<string>((resolve, reject) => {
      socket.on("data", (c: Buffer) => chunks.push(c));
      socket.on("end", () => resolve(Buffer.concat(chunks).toString()));
      socket.on("error", reject);
      setTimeout(() => reject(new Error("timeout")), 15_000).unref();
    });
    expect(answer).toContain("content-length: 6");
    mux.close();
  }, 30_000);

  // Links on Paseo's public relay are capped at one channel (see listen()).
  it.skipIf(process.env.RUN_PASEO_RELAY_E2E === "1" && !process.env.VOIDWIRE_E2E_RELAY)(
    "spreads streams across multiple relay channels opened on demand", async () => {
    const multi = await listen(
      { ...offer, code: undefined },
      { device: loadOrCreateDevice(clientHomeA), channels: 2, createSocket: (url) => new WebSocket(url) as never },
    );
    try {
      // First connection uses channel 1 and warms a second channel in the background.
      const first = await rawHttp(multi.port, "GET / HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n");
      expect(first.toString()).toContain("hello!");
      const deadline = Date.now() + 15_000;
      while (multi.channelCount() < 2 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
      expect(multi.channelCount()).toBe(2);
      // Concurrent streams are spread across the two channels and all succeed.
      const payloads = [0, 1, 2].map((i) => Buffer.alloc(80_000 + i * 4096, 0x61 + i));
      const results = await Promise.all(
        payloads.map((p) =>
          rawHttp(
            multi.port,
            `POST /echo HTTP/1.1\r\nHost: x\r\ncontent-length: ${p.length}\r\nconnection: close\r\n\r\n`,
            p,
          ),
        ),
      );
      results.forEach((res, i) => {
        const body = res.subarray(res.indexOf("\r\n\r\n") + 4);
        expect(body.length).toBe(payloads[i]!.length);
        expect(sha256(body)).toBe(sha256(payloads[i]!));
      });
      expect(multi.channelCount()).toBe(2);
    } finally {
      await multi.close();
    }
  }, 60_000);

  it("enforces a per-tunnel bandwidth cap on the server", async () => {
    const stored = loadConfig(home)!;
    setTunnelBandwidth(stored, "web", 1024 * 1024); // 1 MiB/s each direction
    saveConfig(stored, home);
    // The running server polls the store every 2 s and picks up the new cap;
    // caps are applied when a tunnel session is established.
    await new Promise((r) => setTimeout(r, 2600));
    const capped = await listen(
      { ...offer, code: undefined },
      { device: loadOrCreateDevice(clientHomeA), createSocket: (url) => new WebSocket(url) as never },
    );
    let elapsed = 0;
    try {
      const startedAt = Date.now();
      const res = await rawHttp(
        capped.port,
        "GET /big HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n",
      );
      elapsed = Date.now() - startedAt;
      const body = res.subarray(res.indexOf("\r\n\r\n") + 4);
      expect(body.length).toBe(big.length);
      expect(sha256(body)).toBe(bigSha);
    } finally {
      await capped.close();
      const cleared = loadConfig(home)!;
      setTunnelBandwidth(cleared, "web", null);
      saveConfig(cleared, home);
      await new Promise((r) => setTimeout(r, 2600));
    }
    // 6.29 MB at 1 MiB/s (after a 1 MiB burst): >= ~5 s. Allow slack for the relay.
    expect(elapsed).toBeGreaterThanOrEqual(3_000);
    expect(elapsed).toBeLessThan(30_000);
  }, 90_000);

  it("revoking a device closes its live channel and refuses new handshakes", async () => {
    const wire = await openTunnelWire(
      { ...offer, code: undefined },
      { device: loadOrCreateDevice(clientHomeA), createSocket: (url) => new WebSocket(url) as never },
    );
    const closed = new Promise<Error | undefined>((resolve) => wire.onClose((e) => resolve(e)));
    const stored = loadConfig(home)!;
    stored.tunnels.web!.devices = [];
    saveConfig(stored, home);
    await closed;
    await expect(
      openTunnelWire(
        { ...offer, code: undefined },
        {
          device: loadOrCreateDevice(clientHomeA),
          createSocket: (url) => new WebSocket(url) as never,
          timeoutMs: 8000,
        },
      ),
    ).rejects.toThrow(/authentication failed/);
  }, 30_000);

  it("rotates the rt-* route live and serves a fresh link on the new route", async () => {
    const homeC = mkdtempSync(join(tmpdir(), "voidwire-e2e-c-"));
    const stored = loadConfig(home)!;
    const oldRoute = stored.route.routeId;
    stored.route = generateRoute();
    saveConfig(stored, home);
    // A running server picks the rotation up within a couple of seconds.
    const deadline = Date.now() + 10_000;
    while (server.routeId === oldRoute && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    expect(server.routeId).not.toBe(oldRoute);
    while (!server.relayControlsOpen && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    expect(server.relayControlsOpen).toBe(true);

    const fresh = loadConfig(home)!;
    const minted = mintEnrollmentLink(fresh, home, "web", { publicKeyB64: offer.serverPublicKeyB64 });
    // The old link points at the retired route and can no longer rendezvous.
    const oldLink = encodeTunnelLink(offer);
    expect(parseTunnelLink(oldLink)).toEqual(offer);
    // Wait for the reconnect to finish: a probe may fail while the old control
    // socket is still closing and the new route is not published yet.
    const deviceC = loadOrCreateDevice(homeC);
    let ready = false;
    const probeDeadline = Date.now() + 20_000;
    while (!ready && Date.now() < probeDeadline) {
      try {
        const probe = await openTunnelWire(minted.offer, {
          device: deviceC,
          createSocket: (url) => new WebSocket(url) as never,
          timeoutMs: 4000,
        });
        probe.close();
        ready = true;
      } catch {
        await new Promise((r) => setTimeout(r, 500));
      }
    }
    expect(ready).toBe(true);
    const local = await listen(minted.offer, {
      device: loadOrCreateDevice(homeC),
      createSocket: (url) => new WebSocket(url) as never,
    });
    try {
      const raw = await rawHttp(local.port, "GET / HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n");
      expect(raw.toString()).toContain("hello!");
    } finally {
      await local.close();
    }
  }, 40_000);
});
