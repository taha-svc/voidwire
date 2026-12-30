/**
 * How `voidwire serve` and `voidwire service` get their relay: --relay, then
 * $VOIDWIRE_RELAY, then the relay saved in the home, then a prompt when run in
 * a terminal; otherwise they stop and explain. Paseo's public relay is only for
 * interactive tests. None of these tests contact relay.paseo.sh.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { spawn, spawnSync } from "node:child_process";
import { loadConfig, loadOrCreateConfig, saveConfig, updateConfig } from "../src/server/config.js";
import { startLocalRelay, type LocalRelay } from "./support/local-relay.js";
import { tempDir } from "./support/harness.js";

const CLI = ["--import", "tsx", "src/cli/voidwire.ts"];
const hasScript = spawnSync("script", ["--version"]).status === 0;

function run(args: string[], env: NodeJS.ProcessEnv = {}) {
  const result = spawnSync(process.execPath, [...CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, VOIDWIRE_RELAY: "", ...env },
    timeout: 20_000,
  });
  return { code: result.status, out: `${result.stdout}${result.stderr}` };
}

/** Start `voidwire serve`, resolve once the relay control socket is open (or reject with the output). */
function serveUntilConnected(
  args: string[],
  options: { env?: NodeJS.ProcessEnv; terminalInput?: string } = {},
): Promise<string> {
  const env = { ...process.env, VOIDWIRE_RELAY: "", ...options.env };
  const child = options.terminalInput === undefined
    ? spawn(process.execPath, [...CLI, ...args], { env, stdio: ["ignore", "pipe", "pipe"] })
    : spawn("script", ["-qefc", [process.execPath, ...CLI, ...args].map((a) => `'${a}'`).join(" "), "/dev/null"], {
        env,
        stdio: ["pipe", "pipe", "pipe"],
      });
  if (options.terminalInput !== undefined) {
    // Answer the prompt once it appears (the pty echoes it).
    let asked = 0;
    const answers = options.terminalInput.split("\n").filter(Boolean);
    child.stdout!.on("data", (chunk: Buffer) => {
      const prompts = (chunk.toString().match(/Relay address/g) ?? []).length;
      for (let i = 0; i < prompts && asked < answers.length; i += 1) child.stdin!.write(`${answers[asked++]}\n`);
    });
  }
  return new Promise((resolve, reject) => {
    let out = "";
    const onData = (chunk: Buffer) => {
      out += chunk.toString();
      if (out.includes("Relay control socket open")) {
        child.kill("SIGTERM");
        resolve(out);
      }
    };
    child.stdout!.on("data", onData);
    child.stderr!.on("data", onData);
    child.on("exit", () => reject(new Error(`serve exited before connecting:\n${out}`)));
    setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`serve did not connect:\n${out}`));
    }, 15_000).unref();
  });
}

describe("voidwire serve: choosing a relay", () => {
  let relay: LocalRelay;
  beforeAll(async () => {
    relay = await startLocalRelay();
  });
  afterAll(async () => {
    await relay.close();
  });

  it("stops and explains when no relay is set and nobody can be asked", () => {
    const home = tempDir("voidwire-test-relaycli-");
    const result = run(["serve", "--port", "3000", "--home", home]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/--relay/);
    expect(result.out).toMatch(/VOIDWIRE_RELAY/);
    expect(result.out).toMatch(/deploy\/relay/);
  }, 20_000);

  it("uses $VOIDWIRE_RELAY and saves it for the next start", async () => {
    const home = tempDir("voidwire-test-relaycli-");
    await serveUntilConnected(["serve", "--port", "3000", "--home", home], { env: { VOIDWIRE_RELAY: relay.endpoint } });
    expect(loadConfig(home)!.relay).toEqual({ endpoint: relay.endpoint, useTls: false });
    await serveUntilConnected(["serve", "--home", home]);
  }, 40_000);

  it.skipIf(!hasScript)("asks for the relay in a terminal, and asks again after a bad answer", async () => {
    const home = tempDir("voidwire-test-relaycli-");
    const out = await serveUntilConnected(["serve", "--port", "3000", "--home", home], {
      terminalInput: `ftp://nope\n${relay.endpoint}\n`,
    });
    expect(out).toMatch(/Unsupported relay scheme/);
    expect(loadConfig(home)!.relay).toEqual({ endpoint: relay.endpoint, useTls: false });
  }, 30_000);

  it("refuses Paseo's public relay outside a terminal (systemd, Docker, nohup)", () => {
    const home = tempDir("voidwire-test-relaycli-");
    const result = run(["serve", "--port", "3000", "--relay", "paseo", "--home", home]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/terminal/);
    expect(loadConfig(home)?.relay).toBeUndefined();
  }, 20_000);

  it("refuses Paseo's public relay that an earlier test session saved", () => {
    const home = tempDir("voidwire-test-relaycli-");
    loadOrCreateConfig(home);
    updateConfig(home, (c) => {
      c.relay = { endpoint: "relay.paseo.sh:443", useTls: true };
    });
    const result = run(["serve", "--port", "3000", "--home", home]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/terminal/);
  }, 20_000);
});

describe("voidwire service and link: no relay, no Paseo", () => {
  it("won't install a service without a relay", () => {
    const home = tempDir("voidwire-test-relaycli-");
    const result = run(["service", "--name", "web", "--port", "3000", "--install", "--home", home]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/--relay/);
  }, 20_000);

  it("never installs a service on Paseo's public relay", () => {
    const home = tempDir("voidwire-test-relaycli-");
    for (const args of [["--install"], ["--print"]]) {
      const result = run(["service", "--name", "web", "--port", "3000", "--relay", "paseo", ...args, "--home", home]);
      expect(result.code).toBe(1);
      expect(result.out).toMatch(/Paseo's public relay/);
    }
  }, 30_000);

  it("won't mint a link before a relay is chosen", () => {
    const home = tempDir("voidwire-test-relaycli-");
    const config = loadOrCreateConfig(home);
    config.tunnels.web = { targetHost: "127.0.0.1", targetPort: 3000, createdAt: "x", devices: [], enrollmentCodes: [] };
    saveConfig(config, home);
    const result = run(["link", "--name", "web", "--home", home]);
    expect(result.code).toBe(1);
    expect(result.out).toMatch(/No relay configured/);
  }, 20_000);
});
