import { describe, expect, it } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import type { Socket } from "node:net";
import { TunnelSession, silentLogger } from "../src/server/tunnel-session.js";
import { FakeChannel, startTcpTarget } from "./support/fake-channel.js";
import { sleep } from "./support/harness.js";

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const CAP = 64 * 1024; // bytes/s; the bucket's burst is 68 KiB
const FRAME = 32 * 1024;

/** A target that records what it reads and whether it saw FIN. */
async function recordingTarget(onConnect: (socket: Socket) => void = () => {}) {
  const received: Buffer[] = [];
  let finished: () => void;
  const fin = new Promise<void>((resolve) => (finished = resolve));
  const target = await startTcpTarget((socket) => {
    onConnect(socket);
    socket.on("data", (chunk) => received.push(chunk));
    socket.on("end", () => finished());
  });
  return { ...target, fin, received: () => Buffer.concat(received) };
}

function cappedSession(port: number) {
  const channel = new FakeChannel();
  const session = new TunnelSession({
    ws: channel,
    target: { host: "127.0.0.1", port },
    bandwidthBps: CAP,
    logger: silentLogger,
  });
  return { channel, session };
}

function upload(channel: FakeChannel, streamId: number, payload: Uint8Array): void {
  for (let off = 0; off < payload.length; off += FRAME) {
    channel.feed({ type: "data", streamId, data: payload.subarray(off, off + FRAME) });
  }
}

async function opened(channel: FakeChannel, streamId: number): Promise<void> {
  const deadline = Date.now() + 2_000;
  while (!channel.frames().some((f) => f.type === "opened" && f.streamId === streamId)) {
    if (Date.now() > deadline) throw new Error(`stream ${streamId} never opened`);
    await sleep(10);
  }
}

/**
 * Client-side flow control: send only what the connection window allows,
 * waiting for the server's window_update grants. Returns the bytes sent.
 */
async function sendWithinWindow(
  channel: FakeChannel,
  client: { windowBytes: number; sent: number },
  streamId: number,
  payload: Uint8Array,
  waitMs: number,
): Promise<number> {
  const deadline = Date.now() + waitMs;
  let off = 0;
  while (off < payload.length) {
    const available = client.windowBytes - client.sent + channel.connectionCreditGranted();
    const n = Math.min(FRAME, payload.length - off, available);
    if (n <= 0) {
      if (Date.now() >= deadline) break;
      await sleep(20);
      continue;
    }
    channel.feed({ type: "data", streamId, data: payload.subarray(off, off + n) });
    client.sent += n;
    off += n;
  }
  return off;
}

describe("TunnelSession with a bandwidth cap: flow control", () => {
  it("keeps accepting uploads after earlier uploads were aborted mid-queue", async () => {
    const target = await recordingTarget();
    const windowBytes = 256 * 1024;
    const channel = new FakeChannel();
    const session = new TunnelSession({
      ws: channel,
      target: { host: "127.0.0.1", port: target.port },
      bandwidthBps: CAP,
      initialConnectionWindowBytes: windowBytes,
      initialStreamWindowBytes: 128 * 1024,
      logger: silentLogger,
    });
    const client = { windowBytes, sent: 0 };
    try {
      // Three uploads the client gives up on while they wait for bandwidth.
      for (const streamId of [1, 2, 3]) {
        channel.feed({ type: "open", streamId, host: "ignored", port: 1 });
        await opened(channel, streamId);
        await sendWithinWindow(channel, client, streamId, randomBytes(128 * 1024), 0);
        channel.feed({ type: "close", streamId, reason: 0 });
      }
      channel.feed({ type: "open", streamId: 4, host: "ignored", port: 1 });
      await opened(channel, 4);
      const payload = randomBytes(64 * 1024);
      const sent = await sendWithinWindow(channel, client, 4, payload, 3_000);
      expect(sent).toBe(payload.length);
    } finally {
      session.close();
      target.server.close();
    }
  }, 10_000);
});

describe("TunnelSession with a bandwidth cap: half-close", () => {
  it("writes the whole upload before passing on the client's half-close", async () => {
    const target = await recordingTarget();
    const { channel, session } = cappedSession(target.port);
    try {
      channel.feed({ type: "open", streamId: 1, host: "ignored", port: 1 });
      await opened(channel, 1);
      const payload = randomBytes(200 * 1024);
      upload(channel, 1, payload);
      channel.feed({ type: "half_close", streamId: 1 });
      await target.fin;
      expect(target.received().length).toBe(payload.length);
      expect(sha256(target.received())).toBe(sha256(payload));
    } finally {
      session.close();
      target.server.close();
    }
  }, 10_000);

  it("still delivers the upload when the target finished its side first", async () => {
    // e.g. a server that answers and shuts down its write side immediately.
    const target = await recordingTarget((socket) => socket.end("bye"));
    const { channel, session } = cappedSession(target.port);
    try {
      channel.feed({ type: "open", streamId: 1, host: "ignored", port: 1 });
      await opened(channel, 1);
      const deadline = Date.now() + 2_000;
      while (!channel.frames().some((f) => f.type === "half_close" && f.streamId === 1)) {
        if (Date.now() > deadline) throw new Error("target half-close never relayed");
        await sleep(10);
      }
      const payload = randomBytes(200 * 1024);
      upload(channel, 1, payload);
      channel.feed({ type: "half_close", streamId: 1 });
      await target.fin;
      expect(target.received().length).toBe(payload.length);
      expect(sha256(target.received())).toBe(sha256(payload));
    } finally {
      session.close();
      target.server.close();
    }
  }, 10_000);
});
