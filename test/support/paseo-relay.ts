/**
 * The relay the e2e suite runs against, in this order:
 *   1. $VOIDWIRE_E2E_RELAY (any relay you run),
 *   2. Paseo's public relay, only with RUN_PASEO_RELAY_E2E=1 (a manual check before a release),
 *   3. the pinned Paseo relay image from deploy/relay/docker-compose.yml, when Docker is available,
 *   4. the in-process test relay.
 * So by default the suite exercises Paseo's real relay software and never Paseo's service.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseRelay, PASEO_PUBLIC_RELAY, type RelayConfig } from "../../src/protocol/relay.js";
import { startLocalRelay } from "./local-relay.js";

export interface E2ERelay {
  relay: RelayConfig;
  /** What the suite is running against, for the test names. */
  kind: "custom" | "paseo-public" | "paseo-relay-image" | "test-relay";
  close(): Promise<void>;
}

/** The relay image deploy/relay pins, so the tests and the docs can't drift apart. */
export function pinnedRelayImage(): string {
  const compose = readFileSync(new URL("../../deploy/relay/docker-compose.yml", import.meta.url), "utf8");
  const image = /^\s*image:\s*(ghcr\.io\/getpaseo\/paseo-relay@sha256:[0-9a-f]{64})\s*$/m.exec(compose)?.[1];
  if (!image) throw new Error("deploy/relay/docker-compose.yml has no pinned paseo-relay image");
  return image;
}

const dockerAvailable = () => spawnSync("docker", ["info"], { stdio: "ignore", timeout: 10_000 }).status === 0;

async function waitReady(port: number, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/ready`);
      if (res.ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("paseo-relay container did not become ready");
}

async function startRelayImage(): Promise<E2ERelay> {
  const id = execFileSync(
    "docker",
    ["run", "-d", "--rm", "-p", "127.0.0.1::4000", "-e", "PASEO_RELAY_HOST=0.0.0.0", pinnedRelayImage()],
    { encoding: "utf8", timeout: 300_000 },
  ).trim();
  const mapped = execFileSync("docker", ["port", id, "4000/tcp"], { encoding: "utf8" }).trim().split("\n")[0]!;
  const port = Number(mapped.slice(mapped.lastIndexOf(":") + 1));
  await waitReady(port, 60_000);
  return {
    relay: { endpoint: `127.0.0.1:${port}`, useTls: false },
    kind: "paseo-relay-image",
    close: async () => {
      spawnSync("docker", ["stop", id], { stdio: "ignore", timeout: 30_000 });
    },
  };
}

export async function startE2ERelay(): Promise<E2ERelay> {
  const custom = process.env.VOIDWIRE_E2E_RELAY?.trim();
  if (custom) return { relay: parseRelay(custom), kind: "custom", close: async () => {} };
  if (process.env.RUN_PASEO_RELAY_E2E === "1") {
    return { relay: { ...PASEO_PUBLIC_RELAY }, kind: "paseo-public", close: async () => {} };
  }
  if (dockerAvailable()) return startRelayImage();
  const local = await startLocalRelay();
  return { relay: { endpoint: local.endpoint, useTls: false }, kind: "test-relay", close: () => local.close() };
}
