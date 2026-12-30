/**
 * The relay keeps one control socket per route and one data socket per
 * connection, so two servers on one home (one route) keep replacing each other
 * and break client sessions. Exactly one server may run per home; it serves
 * every registered tunnel.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { spawn, spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { openTunnelWire } from "../src/client/wire-client.js";
import { loadConfig, mintEnrollmentLink } from "../src/server/config.js";
import { renderServiceFile, serverServiceSpec } from "../src/server/service.js";
import { startLocalRelay, type LocalRelay } from "./support/local-relay.js";
import {
  clientSocket,
  createServer,
  createServerHome,
  newDevice,
  sleep,
  tempDir,
  waitForControl,
} from "./support/harness.js";

describe("one server per home", () => {
  let relay: LocalRelay;
  beforeAll(async () => {
    relay = await startLocalRelay();
  });
  afterAll(async () => {
    await relay.close();
  });

  it("refuses to start a second server on the same home", async () => {
    const { home } = createServerHome(relay);
    const first = createServer(home);
    first.start();
    const second = createServer(home);
    try {
      await waitForControl(first);
      const before = relay.controlConnects();
      expect(() => second.start()).toThrow(/already running/);
      await sleep(2_000);
      expect(relay.controlConnects() - before).toBe(0);
      expect(first.relayControlsOpen).toBe(true);
    } finally {
      await second.stop();
      await first.stop();
    }
    const third = createServer(home);
    third.start();
    await waitForControl(third);
    await third.stop();
  }, 15_000);

  it("takes over a lock left behind by a process that is gone", async () => {
    const { home } = createServerHome(relay);
    const dead = spawnSync(process.execPath, ["-e", "process.pid"]).pid!;
    writeFileSync(join(home, "server.lock"), JSON.stringify({ pid: dead, hostname: hostname() }));
    const server = createServer(home);
    try {
      expect(() => server.start()).not.toThrow();
      await waitForControl(server);
    } finally {
      await server.stop();
    }
  });

  it("takes over a lock carrying its own pid after a container restart", async () => {
    // In Docker the server is pid 1 on every start.
    const { home } = createServerHome(relay);
    writeFileSync(join(home, "server.lock"), JSON.stringify({ pid: process.pid, hostname: hostname() }));
    const server = createServer(home);
    try {
      expect(() => server.start()).not.toThrow();
      await waitForControl(server);
    } finally {
      await server.stop();
    }
  });

  it("`voidwire serve` for a second tunnel registers it with the running server and exits", async () => {
    const { home, identity } = createServerHome(relay);
    const cli = (args: string[]) =>
      spawn(process.execPath, ["--import", "tsx", "src/cli/voidwire.ts", ...args, "--home", home], {
        stdio: ["ignore", "pipe", "pipe"],
      });
    const first = cli(["serve", "--port", "9", "--name", "web"]);
    try {
      await sleep(2_500);
      const second = cli(["serve", "--port", "10", "--name", "api"]);
      let out = "";
      second.stdout.on("data", (c) => (out += c));
      second.stderr.on("data", (c) => (out += c));
      const code = await new Promise<number | null>((resolve) => second.on("exit", resolve));
      expect(code).toBe(0);
      expect(out).toMatch(/already running/);
      expect(first.exitCode).toBeNull();

      const { offer } = mintEnrollmentLink(loadConfig(home)!, home, "api", { publicKeyB64: identity.publicKeyB64 });
      const wire = await openTunnelWire(offer, { device: newDevice(), createSocket: clientSocket, timeoutMs: 5_000 });
      expect(wire.ready.maxFramePayloadBytes).toBeGreaterThan(0);
      wire.close();
    } finally {
      first.kill();
    }
  }, 30_000);
});

describe("service files", () => {
  it("install one unit per home that serves every registered tunnel", () => {
    const home = tempDir("voidwire-test-svc-");
    const other = tempDir("voidwire-test-svc-");
    const cliPath = "/opt/voidwire/dist/cli/voidwire.js";
    const unit = renderServiceFile({ ...serverServiceSpec(home, { cliPath }), kind: "systemd" });

    expect(unit.content).toMatch(/ExecStart=.* serve --home /);
    expect(unit.content).not.toContain("--port");
    expect(renderServiceFile({ ...serverServiceSpec(home, { cliPath }), kind: "systemd" }).path).toBe(unit.path);
    expect(renderServiceFile({ ...serverServiceSpec(other, { cliPath }), kind: "systemd" }).path).not.toBe(unit.path);
  });
});
