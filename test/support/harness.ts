import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WebSocket } from "ws";
import { VoidwireServer, type VoidwireServerOptions } from "../../src/server/server.js";
import { loadConfig, loadOrCreateConfig, mintEnrollmentLink, saveConfig } from "../../src/server/config.js";
import { loadOrCreateKeyPair } from "../../src/server/keys.js";
import { loadOrCreateDevice } from "../../src/client/device.js";
import type { TunnelSocket } from "../../src/client/wire-client.js";
import type { LocalRelay } from "./local-relay.js";

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export const tempDir = (prefix: string) => mkdtempSync(join(tmpdir(), prefix));

export const clientSocket = (url: string): TunnelSocket =>
  new WebSocket(url, { perMessageDeflate: false }) as unknown as TunnelSocket;

export const newDevice = () => loadOrCreateDevice(tempDir("voidwire-test-client-"));

/** A server home with tunnel "web" registered against the local relay. */
export function createServerHome(
  relay: LocalRelay,
  tunnel: { targetPort: number; bandwidthBps?: number } = { targetPort: 9 },
) {
  const home = tempDir("voidwire-test-srv-");
  const config = loadOrCreateConfig(home);
  config.relay = { endpoint: relay.endpoint, useTls: false };
  config.tunnels.web = {
    targetHost: "127.0.0.1",
    targetPort: tunnel.targetPort,
    createdAt: new Date().toISOString(),
    devices: [],
    enrollmentCodes: [],
    ...(tunnel.bandwidthBps ? { bandwidthBps: tunnel.bandwidthBps } : {}),
  };
  saveConfig(config, home);
  const identity = loadOrCreateKeyPair(home);
  const mint = () =>
    mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: identity.publicKeyB64 });
  return { home, identity, mint, routeId: config.route.routeId };
}

export function createServer(home: string, options: Omit<VoidwireServerOptions, "home"> = {}) {
  return new VoidwireServer({
    home,
    createWebSocket: (url, headers) => new WebSocket(url, { headers, perMessageDeflate: false }),
    ...options,
  });
}

export async function waitForControl(server: VoidwireServer, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!server.relayControlsOpen) {
    if (Date.now() > deadline) throw new Error("relay control socket did not open");
    await sleep(20);
  }
}
