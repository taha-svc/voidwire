/**
 * The CLI and a running server both write the SQLite store. Every write has to
 * apply its own change to the latest saved state; a write computed from an
 * earlier copy must never bring back a consumed code or a revoked device.
 */
import { describe, expect, it } from "vitest";
import {
  consumeEnrollmentCode,
  loadConfig,
  loadOrCreateConfig,
  mintEnrollmentLink,
  revokeDevice,
  saveConfig,
} from "../src/server/config.js";
import { enrollmentCodeHash } from "../src/protocol/messages.js";
import { tempDir } from "./support/harness.js";

function homeWithTunnel() {
  const home = tempDir("voidwire-test-store-");
  const config = loadOrCreateConfig(home);
  config.relay = { endpoint: "relay.example.com:443", useTls: true }; // never contacted
  config.tunnels.web = { targetHost: "127.0.0.1", targetPort: 3000, createdAt: "2026-01-01T00:00:00.000Z", devices: [], enrollmentCodes: [] };
  saveConfig(config, home);
  return home;
}

const device = (deviceId: string) => ({ deviceId, publicKeyB64: `key-${deviceId}`, addedAt: "2026-01-01T00:00:00.000Z" });

describe("store writes from the CLI and the server", () => {
  it("minting a link from an older copy keeps an enrollment saved since", () => {
    const home = homeWithTunnel();
    const { code } = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    const cliCopy = loadConfig(home)!; // `voidwire link` reads...
    expect(consumeEnrollmentCode(home, "web", enrollmentCodeHash(code), device("dev1"))).not.toBeNull(); // ...the server enrolls...
    mintEnrollmentLink(cliCopy, home, "web", { publicKeyB64: "AA==" }); // ...the CLI writes.

    const web = loadConfig(home)!.tunnels.web!;
    expect(web.devices.map((d) => d.deviceId)).toEqual(["dev1"]);
    expect(web.enrollmentCodes).toHaveLength(1);
    expect(web.enrollmentCodes[0]!.hashHex).not.toBe(enrollmentCodeHash(code));
  });

  it("accepts an enrollment code once and pins the device once", () => {
    const home = homeWithTunnel();
    const { code } = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==", label: "laptop" });
    const hash = enrollmentCodeHash(code);

    expect(consumeEnrollmentCode(home, "web", hash, device("dev1"))?.label).toBe("laptop");
    expect(consumeEnrollmentCode(home, "web", hash, device("dev2"))).toBeNull();
    expect(loadConfig(home)!.tunnels.web!.devices).toEqual([{ ...device("dev1"), label: "laptop" }]);
  });

  it("keeps a code unused when its device id is already pinned to another key", () => {
    const home = homeWithTunnel();
    const a = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    const b = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    consumeEnrollmentCode(home, "web", enrollmentCodeHash(a.code), device("dev1"));

    const impostor = { ...device("dev1"), publicKeyB64: "other-key" };
    expect(consumeEnrollmentCode(home, "web", enrollmentCodeHash(b.code), impostor)).toBeNull();
    const web = loadConfig(home)!.tunnels.web!;
    expect(web.devices).toEqual([device("dev1")]);
    expect(web.enrollmentCodes.map((c) => c.hashHex)).toEqual([enrollmentCodeHash(b.code)]);
  });

  it("rejects expired codes and unknown tunnels", () => {
    const home = homeWithTunnel();
    const { code } = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    const stored = loadConfig(home)!;
    stored.tunnels.web!.enrollmentCodes[0]!.expiresAt = new Date(Date.now() - 1000).toISOString();
    saveConfig(stored, home);

    expect(consumeEnrollmentCode(home, "web", enrollmentCodeHash(code), device("dev1"))).toBeNull();
    expect(consumeEnrollmentCode(home, "__proto__", enrollmentCodeHash(code), device("dev1"))).toBeNull();
    expect(loadConfig(home)!.tunnels.web!.devices).toEqual([]);
  });

  it("revoking keeps a device enrolled after the CLI read the store", () => {
    const home = homeWithTunnel();
    const a = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    const b = mintEnrollmentLink(loadConfig(home)!, home, "web", { publicKeyB64: "AA==" });
    consumeEnrollmentCode(home, "web", enrollmentCodeHash(a.code), device("old"));
    consumeEnrollmentCode(home, "web", enrollmentCodeHash(b.code), device("new"));

    expect(revokeDevice(home, "web", "old")).toBe(true);
    expect(revokeDevice(home, "web", "old")).toBe(false);
    expect(loadConfig(home)!.tunnels.web!.devices.map((d) => d.deviceId)).toEqual(["new"]);
  });
});
