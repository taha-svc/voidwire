// Writes home-0.1.1/voidwire.sqlite with voidwire 0.1.1's own store code, for
// crates/voidwire/tests/migrate.rs. The 0.1 sources are gone from this branch,
// so run it from a checkout of the v0.1.1 tag:
//   git worktree add /tmp/voidwire-0.1.1 v0.1.1
//   mkdir -p /tmp/voidwire-0.1.1/crates/voidwire/tests/fixtures
//   cp crates/voidwire/tests/fixtures/home-0.1.1.ts /tmp/voidwire-0.1.1/crates/voidwire/tests/fixtures/
//   cd /tmp/voidwire-0.1.1 && pnpm install && pnpm exec tsx crates/voidwire/tests/fixtures/home-0.1.1.ts
// then copy home-0.1.1/voidwire.sqlite back here.
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { deviceIdFromPublicKey, enrollmentCodeHash } from "../../../../src/protocol/messages.js";
import {
  consumeEnrollmentCode,
  loadOrCreateConfig,
  loadOrCreateKeyPair,
  mintEnrollmentLink,
  setTunnelBandwidth,
  storePath,
  updateConfig,
} from "../../../../src/server/index.js";

const home = mkdtempSync(join(tmpdir(), "voidwire-0.1.1-"));
const config = loadOrCreateConfig(home);
const { publicKeyB64 } = loadOrCreateKeyPair(home);
// What `serve --relay wss://relay.example.com --port 3000 --bandwidth 2m` and
// `serve --name db --host 10.0.0.2 --port 5432` save (0.1's registerTunnel).
updateConfig(home, (latest) => {
  latest.relay = { endpoint: "relay.example.com:443", useTls: true };
  const tunnels = [
    ["web", "127.0.0.1", 3000],
    ["db", "10.0.0.2", 5432],
  ] as const;
  for (const [name, targetHost, targetPort] of tunnels) {
    const createdAt = new Date().toISOString();
    latest.tunnels[name] = { targetHost, targetPort, createdAt, devices: [], enrollmentCodes: [] };
  }
  setTunnelBandwidth(latest, "web", 2 * 1024 * 1024);
});
// One device paired on web, as the server pins it; one link for db is unused.
const { code } = mintEnrollmentLink(config, home, "web", { label: "laptop", publicKeyB64 });
const deviceKey = new Uint8Array(32).fill(7);
consumeEnrollmentCode(home, "web", enrollmentCodeHash(code), {
  deviceId: deviceIdFromPublicKey(deviceKey),
  publicKeyB64: Buffer.from(deviceKey).toString("base64"),
  addedAt: new Date().toISOString(),
});
mintEnrollmentLink(config, home, "db", { label: "phone", publicKeyB64 });
copyFileSync(storePath(home), fileURLToPath(new URL("home-0.1.1/voidwire.sqlite", import.meta.url)));
rmSync(home, { recursive: true });
