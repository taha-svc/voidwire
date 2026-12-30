/**
 * `--bandwidth` caps a tunnel, not one relay connection: extra channels
 * (`--channels N`) or extra devices must share the same budget.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { connect as tcpConnect, type Server } from "node:net";
import { createHash, randomBytes } from "node:crypto";
import { listen } from "../src/client/listen.js";
import { parseTunnelLink } from "../src/protocol/offer.js";
import { startTcpTarget } from "./support/fake-channel.js";
import { startLocalRelay, type LocalRelay } from "./support/local-relay.js";
import { clientSocket, createServer, createServerHome, newDevice, sleep, waitForControl } from "./support/harness.js";

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function get(port: number, path: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ host: "127.0.0.1", port }, () => socket.write(`GET ${path} HTTP/1.1\r\nHost: x\r\n\r\n`));
    const chunks: Buffer[] = [];
    socket.on("data", (c) => chunks.push(c));
    socket.on("end", () => resolve(Buffer.concat(chunks)));
    socket.on("error", reject);
  });
}

const body = (response: Buffer) => response.subarray(response.indexOf("\r\n\r\n") + 4);

describe("per-tunnel bandwidth cap", () => {
  let relay: LocalRelay;
  let target: { server: Server; port: number };
  const big = randomBytes(256 * 1024);

  beforeAll(async () => {
    relay = await startLocalRelay();
    target = await startTcpTarget((socket) => {
      let buf = Buffer.alloc(0);
      socket.on("data", (c) => {
        buf = Buffer.concat([buf, c]);
        if (buf.indexOf("\r\n\r\n") === -1) return;
        const path = buf.toString("utf8").split(" ")[1];
        if (path === "/big") socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\ncontent-length: ${big.length}\r\n\r\n`), big]));
        else socket.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
      });
    });
  });
  afterAll(async () => {
    await relay.close();
    target.server.close();
  });

  it("is shared by every relay channel of the tunnel", async () => {
    const cap = 256 * 1024;
    const { home, mint } = createServerHome(relay, { targetPort: target.port, bandwidthBps: cap });
    const server = createServer(home);
    server.start();
    const listener = await listen(parseTunnelLink(mint().link), { device: newDevice(), createSocket: clientSocket, channels: 4 });
    try {
      await waitForControl(server);
      await get(listener.port, "/"); // opens channel 1 and warms the other three
      while (listener.channelCount() < 4) await sleep(50);
      const started = Date.now();
      const responses = await Promise.all([1, 2, 3, 4].map(() => get(listener.port, "/big")));
      const seconds = (Date.now() - started) / 1000;
      expect(responses.every((r) => sha256(body(r)) === sha256(big))).toBe(true);
      // 1 MiB through one 256 KiB/s budget with a 256 KiB burst takes ~3 s
      // (~340 KiB/s). Four independent budgets would finish almost at once.
      const rate = responses.reduce((n, r) => n + body(r).length, 0) / seconds;
      expect(rate).toBeLessThan(cap * 2);
    } finally {
      await Promise.race([listener.close(), sleep(1_000)]);
      await server.stop();
    }
  }, 30_000);
});
