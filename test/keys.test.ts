import { describe, expect, it } from "vitest";
import { spawn } from "node:child_process";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { exportPublicKey, exportSecretKey, generateKeyPair } from "@getpaseo/relay/e2ee";
import { keyPairPath, loadOrCreateKeyPair } from "../src/server/keys.js";
import { tempDir } from "./support/harness.js";

describe("server key file", () => {
  // Paseo v0.22.4 packages/server/src/server/daemon-keypair.ts:
  //   z.object({ v: z.literal(2), publicKeyB64: z.string(), secretKeyB64: z.string() })
  it("is written in the shape of Paseo's daemon-keypair.json, mode 0600", () => {
    const home = tempDir("voidwire-test-keys-");
    const identity = loadOrCreateKeyPair(home);
    const file = JSON.parse(readFileSync(keyPairPath(home), "utf8")) as Record<string, unknown>;
    expect(Object.keys(file).sort()).toEqual(["publicKeyB64", "secretKeyB64", "v"]);
    expect(file.v).toBe(2);
    expect(file.publicKeyB64).toBe(identity.publicKeyB64);
    expect(statSync(keyPairPath(home)).mode & 0o777).toBe(0o600);
    expect(loadOrCreateKeyPair(home).publicKeyB64).toBe(identity.publicKeyB64);
  });

  it("still loads a key file written by earlier versions", () => {
    const home = tempDir("voidwire-test-keys-");
    const legacy = generateKeyPair();
    writeFileSync(
      join(home, "daemon-keypair.json"),
      JSON.stringify({ publicKey: exportPublicKey(legacy.publicKey), secretKey: exportSecretKey(legacy.secretKey) }),
      { mode: 0o600 },
    );
    expect(loadOrCreateKeyPair(home).publicKeyB64).toBe(exportPublicKey(legacy.publicKey));
  });

  // `voidwire serve` and `voidwire link` on a fresh home must not each mint a
  // key: links made with the losing key would never connect.
  it("gives every process the same key when several create it at once", async () => {
    const home = tempDir("voidwire-test-keys-");
    const startAt = Date.now() + 1_500;
    const keys = await Promise.all(
      Array.from({ length: 6 }, () => {
        const child = spawn(process.execPath, ["--import", "tsx", "test/support/key-race-child.ts", home, String(startAt)], {
          stdio: ["ignore", "pipe", "inherit"],
        });
        let out = "";
        child.stdout.on("data", (c) => (out += c));
        return new Promise<string>((resolve) => child.on("exit", () => resolve(out)));
      }),
    );
    expect(keys.every((k) => k.length > 0)).toBe(true);
    expect(new Set(keys).size).toBe(1);
    expect(loadOrCreateKeyPair(home).publicKeyB64).toBe(keys[0]);
  }, 20_000);
});
