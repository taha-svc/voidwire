#!/usr/bin/env node
// Release step: node npm/prepare.mjs <version> <path to SHA256SUMS>
// Writes npm/checksums.json with the SHA-256 of each release tarball and sets
// npm/package.json's version, so that `npm pack ./npm` gives the installer
// for that release.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = path.dirname(fileURLToPath(import.meta.url));
const { TARGETS } = createRequire(import.meta.url)("./bin/voidwire.js");

function fail(message) {
  console.error(`prepare.mjs: ${message}`);
  process.exit(1);
}

const [version, sumsPath] = process.argv.slice(2);
if (!version || !sumsPath) {
  fail("usage: node npm/prepare.mjs <version> <path to SHA256SUMS>");
}
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  fail(`${version} isn't a version like 0.2.0`);
}

// sha256sum lines: "<hex>  <file name>" (or " *<file name>" in binary mode).
const sums = new Map();
for (const line of fs.readFileSync(sumsPath, "utf8").split("\n")) {
  const match = /^([0-9a-f]{64}) [ *](.+)$/.exec(line.trim());
  if (match) {
    sums.set(match[2], match[1]);
  }
}

const checksums = {};
for (const target of Object.values(TARGETS)) {
  const asset = `voidwire-${version}-${target}.tar.gz`;
  if (!sums.has(asset)) {
    fail(`${sumsPath} has no checksum for ${asset}`);
  }
  checksums[asset] = sums.get(asset);
}

const packageJsonPath = path.join(packageDir, "package.json");
const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, "utf8"));
packageJson.version = version;
fs.writeFileSync(
  path.join(packageDir, "checksums.json"),
  `${JSON.stringify(checksums, null, 2)}\n`,
);
fs.writeFileSync(packageJsonPath, `${JSON.stringify(packageJson, null, 2)}\n`);
