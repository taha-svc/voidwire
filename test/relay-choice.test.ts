/**
 * voidwire never picks a relay for you. Paseo's public relay is an explicit,
 * test-only choice; everything else is the relay you run.
 */
import { describe, expect, it } from "vitest";
import { isPaseoRelay, parseRelay, PASEO_PUBLIC_RELAY } from "../src/protocol/relay.js";
import { loadConfig, loadOrCreateConfig, mintEnrollmentLink, saveConfig } from "../src/server/config.js";
import { tempDir } from "./support/harness.js";
import { VoidwireServer } from "../src/server/server.js";

describe("parseRelay", () => {
  it.each([
    ["wss://relay.example.com", { endpoint: "relay.example.com:443", useTls: true }],
    ["wss://relay.example.com:8443/", { endpoint: "relay.example.com:8443", useTls: true }],
    ["https://relay.example.com", { endpoint: "relay.example.com:443", useTls: true }],
    ["relay.example.com", { endpoint: "relay.example.com:443", useTls: true }],
    ["relay.example.com:8443", { endpoint: "relay.example.com:8443", useTls: true }],
    ["127.0.0.1:4000", { endpoint: "127.0.0.1:4000", useTls: false }],
    ["localhost:4000", { endpoint: "localhost:4000", useTls: false }],
    ["[::1]:4000", { endpoint: "[::1]:4000", useTls: false }],
    ["ws://127.0.0.1:4000", { endpoint: "127.0.0.1:4000", useTls: false }],
    ["ws://10.0.0.5", { endpoint: "10.0.0.5:80", useTls: false }],
    ["http://192.168.1.2:4000", { endpoint: "192.168.1.2:4000", useTls: false }],
    ["  WSS://Relay.Example.com  ", { endpoint: "relay.example.com:443", useTls: true }],
  ])("reads %j", (input, expected) => {
    expect(parseRelay(input)).toEqual(expected);
  });

  it.each(["paseo", "PASEO", "relay.paseo.sh", "wss://relay.paseo.sh"])("reads %j as Paseo's public relay", (input) => {
    expect(parseRelay(input)).toEqual(PASEO_PUBLIC_RELAY);
  });

  it.each([
    ["ws://relay.example.com", /wss:\/\//],
    ["ws://8.8.8.8:4000", /wss:\/\//],
    ["wss://relay.example.com/relay", /path/],
    ["", /relay/],
    ["ftp://relay.example.com", /wss:\/\//],
    ["relay example.com", /relay/],
    ["relay.example.com:99999", /port/],
  ])("rejects %j", (input, message) => {
    expect(() => parseRelay(input)).toThrow(message);
  });

  it("recognises Paseo's relay only by its exact host", () => {
    expect(isPaseoRelay({ endpoint: "RELAY.PASEO.SH:443" })).toBe(true);
    expect(isPaseoRelay({ endpoint: "relay.paseo.sh:8443" })).toBe(true);
    expect(isPaseoRelay({ endpoint: "relay.paseo.sh.example.com:443" })).toBe(false);
    expect(isPaseoRelay({ endpoint: "myrelay.paseo.sh.local:443" })).toBe(false);
  });
});

describe("no implicit relay", () => {
  it("creates new state without a relay", () => {
    const home = tempDir("voidwire-test-relay-");
    expect(loadOrCreateConfig(home).relay).toBeUndefined();
    expect(loadConfig(home)!.relay).toBeUndefined();
  });

  it("won't mint a link before a relay is chosen", () => {
    const home = tempDir("voidwire-test-relay-");
    const config = loadOrCreateConfig(home);
    config.tunnels.web = { targetHost: "127.0.0.1", targetPort: 3000, createdAt: "x", devices: [], enrollmentCodes: [] };
    saveConfig(config, home);
    expect(() => mintEnrollmentLink(config, home, "web", { publicKeyB64: "AA==" })).toThrow(/relay/i);
  });

  it("won't start a server before a relay is chosen", () => {
    const home = tempDir("voidwire-test-relay-");
    loadOrCreateConfig(home);
    const server = new VoidwireServer({ home });
    expect(() => server.start()).toThrow(/relay/i);
  });
});
