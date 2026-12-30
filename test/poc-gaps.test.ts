import { describe, expect, it } from "vitest";
import { createServer, type Server } from "node:net";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import {
  decodeNetworkTunnelFrame,
  encodeNetworkTunnelFrame,
  type NetworkTunnelFrame,
} from "@getpaseo/protocol/network-tunnel";
import { CongestionMonitor } from "../src/shared/congestion.js";
import { TokenBucket, formatRate, parseRate } from "../src/shared/rate-limit.js";
import {
  generateRoute,
  loadConfig,
  loadOrCreateConfig,
  mintEnrollmentLink,
  saveConfig,
  setTunnelBandwidth,
  storePath,
  type TunnelConfigFile,
} from "../src/server/config.js";
import { loadOrCreateKeyPair } from "../src/server/keys.js";
import { appendAudit, readAudit, storeRevision } from "../src/server/store.js";
import {
  activationCommands,
  renderLaunchdPlist,
  renderSystemdUnit,
  serviceLabel,
  writeServiceFile,
  type ServiceSpec,
} from "../src/server/service.js";
import { TunnelSession, type TunnelChannelLike, silentLogger } from "../src/server/tunnel-session.js";

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "voidwire-gaps-"));
}

function sha256(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("rate parsing and token bucket", () => {
  it("parses human rates into bytes per second", () => {
    expect(parseRate("512k")).toBe(512 * 1024);
    expect(parseRate("2m")).toBe(2 * 1024 * 1024);
    expect(parseRate("8mbit")).toBe(1024 * 1024);
    expect(parseRate("65536")).toBe(65536);
    expect(parseRate("0")).toBeNull();
    expect(parseRate("fast")).toBeNull();
    expect(parseRate("-5")).toBeNull();
    expect(formatRate(512 * 1024)).toBe("512k");
    expect(formatRate(3 * 1024 * 1024)).toBe("3m");
  });

  it("refills over time and reports wait time", () => {
    const t0 = 1_000_000;
    const bucket = new TokenBucket(100_000, 100_000, t0);
    expect(bucket.available(t0)).toBe(100_000);
    expect(bucket.take(60_000, t0)).toBe(true);
    expect(bucket.take(60_000, t0)).toBe(false);
    expect(bucket.msUntil(60_000, t0)).toBeGreaterThan(0);
    // 0.2 s later 20 000 bytes refilled: 40 000 left + 20 000 = exactly 60 000.
    expect(bucket.take(60_000, t0 + 200)).toBe(true);
    expect(bucket.take(1, t0 + 200)).toBe(false);
    // 0.5 s later 50 000 bytes have refilled.
    expect(bucket.available(t0 + 700)).toBe(50_000);
    expect(bucket.take(50_000, t0 + 700)).toBe(true);
  });

  it("never lets the burst drop below one max-size tunnel frame", () => {
    const bucket = new TokenBucket(1024);
    expect(bucket.burstBytes).toBeGreaterThanOrEqual(65_513);
    expect(bucket.take(65_513)).toBe(true);
  });
});

describe("send-buffer congestion monitor", () => {
  it("flags congestion above high water and clears below low water", async () => {
    let buffered = 0;
    const monitor = new CongestionMonitor(() => buffered, {
      highWaterBytes: 1000,
      lowWaterBytes: 400,
      pollIntervalMs: 1,
    });
    let writableEvents = 0;
    monitor.onWritable(() => {
      writableEvents += 1;
    });
    expect(monitor.isCongested).toBe(false);

    buffered = 1500;
    monitor.notifySent();
    expect(monitor.isCongested).toBe(true);
    let released = false;
    const waiting = monitor.waitWritable().then(() => {
      released = true;
    });
    await sleep(5);
    expect(released).toBe(false);

    // Still above low water: stays congested.
    buffered = 600;
    await sleep(10);
    expect(monitor.isCongested).toBe(true);

    buffered = 300;
    await waiting;
    expect(released).toBe(true);
    expect(monitor.isCongested).toBe(false);
    expect(writableEvents).toBe(1);
    monitor.dispose();
  });

  it("resolves immediately when not congested and on dispose", async () => {
    const monitor = new CongestionMonitor(() => 0);
    await expect(monitor.waitWritable()).resolves.toBeUndefined();
    const blocked = new CongestionMonitor(() => 10_000, { highWaterBytes: 100, lowWaterBytes: 10 });
    blocked.notifySent();
    const p = blocked.waitWritable();
    blocked.dispose();
    await expect(p).resolves.toBeUndefined();
    expect(blocked.isCongested).toBe(false);
  });
});

describe("SQLite state store", () => {
  it("round-trips tunnels, devices, codes, route and bandwidth", () => {
    const home = tmp();
    const config = loadOrCreateConfig(home);
    config.relay = { endpoint: "relay.example.com:443", useTls: true }; // never contacted
    const identity = loadOrCreateKeyPair(home);
    config.tunnels.web = {
      targetHost: "127.0.0.1",
      targetPort: 3000,
      createdAt: new Date().toISOString(),
      devices: [],
      enrollmentCodes: [],
    };
    setTunnelBandwidth(config, "web", 2 * 1024 * 1024);
    saveConfig(config, home);
    const minted = mintEnrollmentLink(config, home, "web", {
      publicKeyB64: identity.publicKeyB64,
      label: "laptop",
      ttlSeconds: 120,
    });
    const loaded = loadConfig(home)!;
    expect(loaded.route).toEqual(config.route);
    expect(loaded.relay).toEqual(config.relay);
    expect(loaded.tunnels.web!.bandwidthBps).toBe(2 * 1024 * 1024);
    expect(loaded.tunnels.web!.enrollmentCodes).toHaveLength(1);
    expect(loaded.tunnels.web!.enrollmentCodes[0]!.hashHex).not.toBe(minted.code);
    expect(loaded.tunnels.web!.enrollmentCodes[0]!.label).toBe("laptop");

    // Pin a device, round-trip, then revoke by clearing.
    loaded.tunnels.web!.devices.push({
      deviceId: "abc123",
      publicKeyB64: identity.publicKeyB64,
      addedAt: new Date().toISOString(),
      label: "laptop",
    });
    loaded.tunnels.web!.enrollmentCodes = [];
    setTunnelBandwidth(loaded, "web", null);
    saveConfig(loaded, home);
    const again = loadConfig(home)!;
    expect(again.tunnels.web!.devices).toHaveLength(1);
    expect(again.tunnels.web!.devices[0]!.deviceId).toBe("abc123");
    expect(again.tunnels.web!.enrollmentCodes).toHaveLength(0);
    expect(again.tunnels.web!.bandwidthBps).toBeUndefined();
  });

  it("bumps a revision counter on every save and never stores plaintext codes", () => {
    const home = tmp();
    const config = loadOrCreateConfig(home);
    config.relay = { endpoint: "relay.example.com:443", useTls: true }; // never contacted
    const identity = loadOrCreateKeyPair(home);
    config.tunnels.web = {
      targetHost: "127.0.0.1",
      targetPort: 3000,
      createdAt: new Date().toISOString(),
      devices: [],
      enrollmentCodes: [],
    };
    saveConfig(config, home);
    const r1 = storeRevision(home);
    const minted = mintEnrollmentLink(config, home, "web", { publicKeyB64: identity.publicKeyB64 });
    const r2 = storeRevision(home);
    expect(r2).toBeGreaterThan(r1);
    const raw = readFileSync(storePath(home)).toString("latin1");
    expect(raw).not.toContain(minted.code);
    expect(raw.startsWith("SQLite format 3")).toBe(true);
  });

  it("migrates a legacy config.json once and renames it", () => {
    const home = tmp();
    const route = generateRoute();
    const legacy = {
      version: 1,
      relay: { endpoint: "relay.paseo.sh:443", useTls: true },
      route: { secretB64: route.secretB64, routeId: route.routeId, rotatedAt: route.rotatedAt },
      tunnels: {
        web: {
          targetHost: "127.0.0.1",
          targetPort: 4000,
          createdAt: new Date().toISOString(),
          devices: [{ deviceId: "dev1", publicKeyB64: "AAAA", addedAt: new Date().toISOString(), label: "old" }],
          enrollmentCodes: [],
          bandwidthBps: 65536,
        },
      },
    };
    writeFileSync(join(home, "config.json"), JSON.stringify(legacy));
    const loaded = loadConfig(home)!;
    expect(loaded.route.routeId).toBe(route.routeId);
    expect(loaded.tunnels.web!.targetPort).toBe(4000);
    expect(loaded.tunnels.web!.devices[0]!.deviceId).toBe("dev1");
    expect(loaded.tunnels.web!.bandwidthBps).toBe(65536);
    expect(() => readFileSync(join(home, "config.json"))).toThrow();
    expect(readFileSync(join(home, "config.json.migrated"), "utf8")).toContain("dev1");
  });

  it("records audit entries", () => {
    const home = tmp();
    loadOrCreateConfig(home);
    appendAudit(home, { event: "device_enrolled", tunnel: "web", deviceId: "d1", detail: "laptop" });
    appendAudit(home, { event: "device_revoked", tunnel: "web", deviceId: "d1" });
    const entries = readAudit(home, 10);
    expect(entries).toHaveLength(2);
    expect(entries[0]!.event).toBe("device_revoked");
    expect(entries[1]!.detail).toBe("laptop");
  });
});

describe("service packaging", () => {
  const spec: ServiceSpec = {
    name: "web",
    nodePath: "/usr/bin/node",
    cliPath: "/opt/voidwire/dist/cli/voidwire.js",
    home: "/home/user/.voidwire",
    args: ["serve", "--port", "3000", "--name", "web", "--home", "/home/user/.voidwire"],
  };

  it("renders a hardened systemd user unit", () => {
    const unit = renderSystemdUnit(spec);
    expect(unit).toContain("ExecStart=/usr/bin/node /opt/voidwire/dist/cli/voidwire.js serve --port 3000");
    expect(unit).toContain("Environment=VOIDWIRE_HOME=/home/user/.voidwire");
    expect(unit).toContain("Restart=always");
    expect(unit).toContain("WantedBy=default.target");
    expect(unit).toContain("ProtectSystem=strict");
    expect(unit).toContain("ReadWritePaths=/home/user/.voidwire");
  });

  it("quotes arguments with spaces and escapes XML in the launchd plist", () => {
    const quoted = renderSystemdUnit({ ...spec, home: "/home/ta ha/.voidwire" });
    expect(quoted).toContain('Environment="VOIDWIRE_HOME=/home/ta ha/.voidwire"');
    const spaced = renderSystemdUnit({ ...spec, args: [...spec.args, "--label", "two words"] });
    expect(spaced).toContain('--label "two words"');
    const plist = renderLaunchdPlist({ ...spec, name: "my-app", args: [...spec.args, "--label", "a&b<c>"] });
    expect(plist).toContain(`<string>${serviceLabel("my-app")}</string>`);
    expect(plist).toContain("a&amp;b&lt;c&gt;");
    expect(plist).toContain("<key>KeepAlive</key>");
    expect(plist).toContain("/home/user/.voidwire/logs/my-app.out.log");
  });

  it("writes the unit file and returns activation commands", () => {
    const xdg = tmp();
    const home = tmp();
    const prev = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = xdg;
    try {
      const result = writeServiceFile({
        ...spec,
        home,
        args: ["serve", "--port", "3000", "--name", "web", "--home", home],
        kind: "systemd",
      });
      expect(result.path).toBe(join(xdg, "systemd", "user", "voidwire-web.service"));
      expect(readFileSync(result.path, "utf8")).toContain("ExecStart=");
      expect(result.commands.some((c) => c.includes("systemctl --user daemon-reload"))).toBe(true);
      expect(activationCommands("launchd", "/tmp/x.plist")[0]).toContain("launchctl bootout");
    } finally {
      if (prev === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = prev;
    }
  });
});

class FakeChannel implements TunnelChannelLike {
  readyState = 1;
  readonly sent: Uint8Array[] = [];
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();
  private readonly writableListeners = new Set<() => void>();
  private congestionFlag = false;

  send = (data: string | Uint8Array | ArrayBuffer): void => {
    const bytes =
      typeof data === "string"
        ? new TextEncoder().encode(data)
        : data instanceof Uint8Array
          ? data.slice()
          : new Uint8Array(data).slice();
    this.sent.push(bytes);
  };

  close = (): void => {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.emit("close");
  };

  on = (event: string, listener: (...args: unknown[]) => void): void => {
    let set = this.listeners.get(event);
    if (!set) this.listeners.set(event, (set = new Set()));
    set.add(listener);
  };

  emit(event: string, ...args: unknown[]): void {
    for (const listener of this.listeners.get(event) ?? []) listener(...args);
  }

  isCongested = (): boolean => this.congestionFlag;
  onWritable = (listener: () => void): (() => void) => {
    this.writableListeners.add(listener);
    return () => this.writableListeners.delete(listener);
  };

  setCongested(value: boolean): void {
    this.congestionFlag = value;
    if (!value) for (const listener of Array.from(this.writableListeners)) listener();
  }

  frames(): NetworkTunnelFrame[] {
    return this.sent.map((b) => decodeNetworkTunnelFrame(b) as NetworkTunnelFrame);
  }

  dataBytes(streamId: number): Buffer {
    const chunks: Buffer[] = [];
    for (const frame of this.frames()) {
      if (frame.type === "data" && frame.streamId === streamId) chunks.push(Buffer.from(frame.data));
    }
    return Buffer.concat(chunks);
  }

  feed(frame: NetworkTunnelFrame): void {
    this.emit("message", encodeNetworkTunnelFrame(frame), true);
  }
}

async function startTarget(onConnection: (socket: import("node:net").Socket) => void): Promise<{ server: Server; port: number }> {
  const server = createServer({ allowHalfOpen: true }, onConnection);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { server, port: (server.address() as { port: number }).port };
}

describe("server tunnel session: bandwidth caps and send backpressure", () => {
  it("shapes target -> client traffic to the configured cap", async () => {
    const payload = randomBytes(160 * 1024);
    const target = await startTarget((socket) => {
      socket.end(payload);
    });
    const channel = new FakeChannel();
    const session = new TunnelSession({
      ws: channel,
      target: { host: "127.0.0.1", port: target.port },
      bandwidthBps: 120 * 1024,
      logger: silentLogger,
    });
    try {
      channel.feed({ type: "open", streamId: 1, host: "ignored", port: 1 });
      const startedAt = Date.now();
      // 160 KiB with a 120 KB/s bucket: the burst covers ~120 KB, the rest takes ~0.34 s.
      while (channel.dataBytes(1).length < payload.length && Date.now() - startedAt < 8000) {
        await sleep(20);
      }
      const elapsed = Date.now() - startedAt;
      const received = channel.dataBytes(1);
      expect(received.length).toBe(payload.length);
      expect(sha256(received)).toBe(sha256(payload));
      expect(elapsed).toBeGreaterThanOrEqual(250);
      expect(elapsed).toBeLessThan(4000);
    } finally {
      session.close(1000, "done");
      target.server.close();
    }
  }, 15_000);

  it("shapes client -> target traffic through delayed credit and delivers all bytes", async () => {
    const received: Buffer[] = [];
    const target = await startTarget((socket) => {
      socket.on("data", (chunk) => received.push(chunk));
    });
    const channel = new FakeChannel();
    const session = new TunnelSession({
      ws: channel,
      target: { host: "127.0.0.1", port: target.port },
      bandwidthBps: 64 * 1024,
      logger: silentLogger,
    });
    try {
      channel.feed({ type: "open", streamId: 1, host: "ignored", port: 1 });
      await sleep(30);
      const payload = randomBytes(120 * 1024);
      const startedAt = Date.now();
      // Send in 16 KiB frames (inside the initial 512 KiB stream window).
      for (let off = 0; off < payload.length; off += 16 * 1024) {
        channel.feed({ type: "data", streamId: 1, data: payload.subarray(off, off + 16 * 1024) });
      }
      while (Buffer.concat(received).length < payload.length && Date.now() - startedAt < 8000) {
        await sleep(20);
      }
      const elapsed = Date.now() - startedAt;
      const all = Buffer.concat(received);
      expect(all.length).toBe(payload.length);
      expect(sha256(all)).toBe(sha256(payload));
      // 120 KiB at 64 KiB/s with a 68 KiB burst: the last ~52 KiB must wait
      // for tokens, which takes >= ~0.8 s.
      expect(elapsed).toBeGreaterThanOrEqual(500);
    } finally {
      session.close(1000, "done");
      target.server.close();
    }
  }, 15_000);

  it("pauses target reads while the relay socket is congested and resumes on drain", async () => {
    const payload = randomBytes(96 * 1024);
    const target = await startTarget((socket) => {
      socket.end(payload);
    });
    const channel = new FakeChannel();
    channel.setCongested(true);
    let writable = false;
    const session = new TunnelSession({
      ws: {
        ...channel,
        send: channel.send,
        close: channel.close,
        on: channel.on,
        isCongested: () => !writable,
        onWritable: channel.onWritable,
      },
      target: { host: "127.0.0.1", port: target.port },
      logger: silentLogger,
    });
    try {
      channel.feed({ type: "open", streamId: 1, host: "ignored", port: 1 });
      await sleep(150);
      // Opened frame is queued (small control frame), but no data frame may be sent while congested.
      expect(channel.dataBytes(1).length).toBe(0);
      writable = true;
      channel.setCongested(false);
      const startedAt = Date.now();
      while (channel.dataBytes(1).length < payload.length && Date.now() - startedAt < 5000) {
        await sleep(20);
      }
      const received = channel.dataBytes(1);
      expect(received.length).toBe(payload.length);
      expect(sha256(received)).toBe(sha256(payload));
    } finally {
      session.close(1000, "done");
      target.server.close();
    }
  }, 15_000);
});

describe("config file shape stays valid", () => {
  it("keeps tunnel records serialisable", () => {
    const home = tmp();
    const config: TunnelConfigFile = loadOrCreateConfig(home);
    saveConfig(config, home);
    expect(JSON.parse(JSON.stringify(config)).version).toBe(1);
  });
});
