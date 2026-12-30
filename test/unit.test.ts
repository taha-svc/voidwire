import { describe, expect, it } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import {
  encodeTunnelLink,
  parseTunnelLink,
  type TunnelOffer,
} from "../src/protocol/offer.js";
import {
  authTranscript,
  enrollmentCodeHash,
  parseDeviceKey,
  randomBytes,
  signAuth,
  verifyAuth,
} from "../src/protocol/messages.js";
import { validateTarget, loadOrCreateConfig, saveConfig, mintEnrollmentLink, generateRoute, storePath } from "../src/server/config.js";
import { loadOrCreateKeyPair } from "../src/server/keys.js";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";

const baseOffer: TunnelOffer = {
  v: 1,
  relay: { endpoint: "relay.paseo.sh:443", useTls: true },
  serverId: "rt-2nrmx77olntinarpfhkhs7win5pheswrd3tjcup6foc3uqkiz4dq",
  serverPublicKeyB64: "cE9jZk x".replace(" ", ""),
  tunnel: "web",
  code: "one-time-code",
  label: "My app",
};

describe("pairing offer", () => {
  it("round trips through the link fragment", () => {
    const link = encodeTunnelLink(baseOffer);
    expect(link.startsWith("voidwire://v1#")).toBe(true);
    expect(parseTunnelLink(link)).toEqual(baseOffer);
    // The payload must not contain the secret in a URL-visible form.
    expect(link.split("#")[1]).not.toContain("one-time-code");
  });

  it("rejects legacy server ids and bad versions", () => {
    expect(() => parseTunnelLink(linkOf({ ...baseOffer, serverId: "srv_123" }))).toThrow();
    expect(() => parseTunnelLink(linkOf({ ...baseOffer, v: 2 as 1 }))).toThrow();
    expect(() => parseTunnelLink("https://app.paseo.sh/#offer=abc")).toThrow();
  });

  it("requires TLS flag", () => {
    const noTls = { ...baseOffer, relay: { endpoint: "relay.paseo.sh:443" } } as unknown as TunnelOffer;
    expect(() => parseTunnelLink(linkOf(noTls))).toThrow();
  });
});

function linkOf(offer: TunnelOffer): string {
  return encodeTunnelLink(offer);
}

describe("device auth transcript", () => {
  it("verifies a signature and rejects tampered bindings", () => {
    const secretKey = randomBytes(32);
    const device = parseDeviceKey(secretKey);
    const serverStatic = randomBytes(32);
    const nonce = randomBytes(32);
    const input = {
      serverStaticPublicKey: serverStatic,
      tunnel: "web",
      nonce,
      devicePublicKey: device.publicKey,
    };
    const signature = signAuth(input, secretKey);
    expect(verifyAuth(input, signature)).toBe(true);
    expect(verifyAuth({ ...input, tunnel: "other" }, signature)).toBe(false);
    expect(verifyAuth({ ...input, serverStaticPublicKey: randomBytes(32) }, signature)).toBe(false);
    expect(verifyAuth({ ...input, nonce: randomBytes(32) }, signature)).toBe(false);
    expect(verifyAuth(input, "AAAA")).toBe(false);
    // The transcript is stable and domain-separated.
    expect(Buffer.from(authTranscript(input)).toString("utf8")).toContain("voidwire/auth/1");
    const other = parseDeviceKey(randomBytes(32));
    expect(verifyAuth({ ...input, devicePublicKey: other.publicKey }, signature)).toBe(false);
  });

  it("signature is a standard Ed25519 signature over the transcript", () => {
    const secretKey = randomBytes(32);
    const device = parseDeviceKey(secretKey);
    const input = {
      serverStaticPublicKey: randomBytes(32),
      tunnel: "web",
      nonce: randomBytes(32),
      devicePublicKey: device.publicKey,
    };
    const sig = Buffer.from(signAuth(input, secretKey), "base64");
    expect(ed25519.verify(sig, authTranscript(input), device.publicKey)).toBe(true);
  });
});

describe("enrollment codes", () => {
  it("hashes codes with a domain prefix and stores only the hash", () => {
    const h = enrollmentCodeHash("secret-code");
    expect(h).toMatch(/^[0-9a-f]{64}$/);
    expect(h).not.toContain("secret-code");
    expect(enrollmentCodeHash("other")).not.toBe(h);
  });

  it("mints single-use codes, prunes expired ones, keeps the key out of config", () => {
    const home = mkdtempSync(join(tmpdir(), "voidwire-unit-"));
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
    const a = mintEnrollmentLink(config, home, "web", { publicKeyB64: identity.publicKeyB64, ttlSeconds: 60 });
    const b = mintEnrollmentLink(config, home, "web", { publicKeyB64: identity.publicKeyB64, ttlSeconds: 60 });
    expect(a.code).not.toBe(b.code);
    expect(a.link).not.toContain(a.code);
    // State lives in SQLite now; the plaintext code must never be persisted.
    const raw = readFileSync(storePath(home)).toString("latin1");
    expect(raw).not.toContain(a.code);
    expect(raw.length).toBeGreaterThan(0);
    expect(config.tunnels.web!.enrollmentCodes).toHaveLength(2);
    // Expired codes are pruned at mint time.
    config.tunnels.web!.enrollmentCodes[0]!.expiresAt = new Date(Date.now() - 1000).toISOString();
    saveConfig(config, home);
    mintEnrollmentLink(config, home, "web", { publicKeyB64: identity.publicKeyB64, ttlSeconds: 60 });
    expect(config.tunnels.web!.enrollmentCodes).toHaveLength(2);
    expect(raw).not.toContain(identity.keyPair.secretKey.toString());
  });
});

describe("target policy", () => {
  it("allows loopback and private targets only", () => {
    expect(validateTarget("127.0.0.1", 3000)).toBeNull();
    expect(validateTarget("localhost", 5432)).toBeNull();
    expect(validateTarget("::1", 8080)).toBeNull();
    expect(validateTarget("10.1.2.3", 80)).toBeNull();
    expect(validateTarget("192.168.1.5", 80)).toBeNull();
    expect(validateTarget("172.20.0.2", 80)).toBeNull();
    expect(validateTarget("169.254.169.254", 80)).toMatch(/link-local|metadata/);
    expect(validateTarget("8.8.8.8", 53)).toMatch(/loopback or private/);
    expect(validateTarget("example.com", 80)).toMatch(/IP address or localhost/);
    expect(validateTarget("127.0.0.1", 0)).toMatch(/port/);
  });

  it("rotates to a fresh valid rt-* route", () => {
    const a = generateRoute();
    const b = generateRoute();
    expect(a.routeId).toMatch(/^rt-[a-z2-7]{52}$/);
    expect(a.routeId).not.toBe(b.routeId);
    expect(a.secretB64).not.toBe(b.secretB64);
  });
});
