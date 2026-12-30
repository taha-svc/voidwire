import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig, loadOrCreateConfig, saveConfig } from "../src/server/config.js";
import { tempDir } from "./support/harness.js";

function homeWithTunnel(): string {
  const home = tempDir("voidwire-test-cli-");
  const config = loadOrCreateConfig(home);
  config.relay = { endpoint: "relay.example.com:443", useTls: true }; // never contacted
  config.tunnels.web = { targetHost: "127.0.0.1", targetPort: 3000, createdAt: "2026-01-01T00:00:00.000Z", devices: [], enrollmentCodes: [] };
  saveConfig(config, home);
  return home;
}

function voidwire(home: string, args: string[]) {
  const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/voidwire.ts", ...args, "--home", home], {
    encoding: "utf8",
  });
  return { code: result.status, out: `${result.stdout}${result.stderr}` };
}

describe("voidwire link --ttl", () => {
  // Previously anything that wasn't a positive number (abc, 0) quietly became the 600 s default.
  it.each(["abc", "0", "12.5", "-60"])("rejects --ttl %s without minting a code", (ttl) => {
    const home = homeWithTunnel();
    const result = voidwire(home, ["link", "--name", "web", "--ttl", ttl]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/--ttl/);
    expect(loadConfig(home)!.tunnels.web!.enrollmentCodes).toHaveLength(0);
  }, 15_000);

  it("uses a valid --ttl", () => {
    const home = homeWithTunnel();
    const before = Date.now();
    const result = voidwire(home, ["link", "--name", "web", "--ttl", "300"]);
    expect(result.code).toBe(0);
    const [code] = loadConfig(home)!.tunnels.web!.enrollmentCodes;
    expect(Date.parse(code!.expiresAt) - before).toBeGreaterThan(299_000);
    expect(Date.parse(code!.expiresAt) - before).toBeLessThan(310_000);
  }, 15_000);
});

describe("one voidwire CLI for both ends", () => {
  it("is installed as voidwire and as the vw alias", () => {
    const pkg = JSON.parse(readFileSync("package.json", "utf8")) as { bin: Record<string, string> };
    expect(pkg.bin).toEqual({ voidwire: "./dist/cli/voidwire.js", vw: "./dist/cli/voidwire.js" });
  });

  it("lists server and client commands in --help", () => {
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/voidwire.ts", "--help"], { encoding: "utf8" });
    expect(result.status).toBe(0);
    for (const command of ["serve", "link", "devices", "revoke", "rotate-route", "status", "audit", "service", "connect", "probe", "whoami"]) {
      expect(result.stdout).toMatch(new RegExp(`voidwire ${command}\\b`));
    }
  });

  it("runs client commands with their own home", () => {
    const clientHome = tempDir("voidwire-test-client-");
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/voidwire.ts", "whoami", "--client-home", clientHome], {
      encoding: "utf8",
    });
    expect(result.status).toBe(0);
    const device = JSON.parse(readFileSync(join(clientHome, "device.json"), "utf8")) as { deviceId: string };
    expect(result.stdout).toContain(device.deviceId);
  });

  it("only accepts voidwire:// links", () => {
    const run = (link: string) =>
      spawnSync(process.execPath, ["--import", "tsx", "src/cli/voidwire.ts", "probe", link, "--client-home", tempDir("voidwire-test-client-")], {
        encoding: "utf8",
      });
    const old = run("paseo-tunnel://v1#eyJ2IjoxfQ");
    expect(old.status).toBe(1);
    expect(old.stderr).toMatch(/voidwire:\/\/v1#/);
  });
});
