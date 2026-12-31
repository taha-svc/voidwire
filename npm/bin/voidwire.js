#!/usr/bin/env node
// npm shim for voidwire. On first use it downloads this platform's release
// tarball from GitHub, checks its SHA-256 against checksums.json, extracts it
// into binary/ inside the package and then runs the voidwire binary in it.
"use strict";

const { spawn, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const PACKAGE_DIR = path.join(__dirname, "..");
const BINARY_DIR = path.join(PACKAGE_DIR, "binary");
const REPO_URL = "https://github.com/taha-svc/voidwire";
// VOIDWIRE_DOWNLOAD_BASE replaces this, e.g. for a mirror or a test server.
const DEFAULT_DOWNLOAD_BASE = `${REPO_URL}/releases/download`;
const DOWNLOAD_TIMEOUT_MS = 5 * 60 * 1000;
const TAR_TIMEOUT_MS = 60 * 1000;

// Release targets by `${process.platform} ${process.arch}`.
const TARGETS = {
  "linux x64": "x86_64-unknown-linux-musl",
  "linux arm64": "aarch64-unknown-linux-musl",
  "darwin x64": "x86_64-apple-darwin",
  "darwin arm64": "aarch64-apple-darwin",
};

const FORWARDED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"];

function releaseTarget() {
  const platform = `${process.platform} ${process.arch}`;
  const target = TARGETS[platform];
  if (!target) {
    throw new Error(
      `there is no voidwire release binary for ${platform}. ` +
        "Release binaries cover Linux and macOS on x64 and arm64; on other " +
        `systems build it from source: ${REPO_URL}`,
    );
  }
  return target;
}

function readChecksums() {
  const file = path.join(PACKAGE_DIR, "checksums.json");
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    throw new Error(
      `can't read ${file} (${err.message}), so the download can't be ` +
        "verified. Reinstall the voidwire package.",
    );
  }
}

async function download(url) {
  let response;
  let body;
  try {
    // The timeout covers the body too.
    response = await fetch(url, {
      signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    });
    if (response.ok) {
      body = Buffer.from(await response.arrayBuffer());
    }
  } catch (err) {
    const reason = err.cause ? err.cause.message : err.message;
    throw new Error(`downloading ${url} failed: ${reason}`);
  }
  if (!response.ok) {
    throw new Error(`downloading ${url} failed: HTTP ${response.status}`);
  }
  return body;
}

// Returns the path of the voidwire binary, downloading it if it isn't there.
async function ensureBinary() {
  const target = releaseTarget();
  const { version } = JSON.parse(
    fs.readFileSync(path.join(PACKAGE_DIR, "package.json"), "utf8"),
  );
  const name = `voidwire-${version}-${target}`;
  const binary = path.join(BINARY_DIR, name, "voidwire");
  if (fs.existsSync(binary)) {
    return binary;
  }

  const asset = `${name}.tar.gz`;
  const expected = readChecksums()[asset];
  if (!expected) {
    throw new Error(`checksums.json has no checksum for ${asset}`);
  }
  const base = (process.env.VOIDWIRE_DOWNLOAD_BASE || DEFAULT_DOWNLOAD_BASE)
    .replace(/\/+$/, "");
  const url = `${base}/v${version}/${asset}`;
  const tarball = await download(url);
  const actual = crypto.createHash("sha256").update(tarball).digest("hex");
  if (actual !== expected) {
    throw new Error(
      `checksum mismatch for ${url}: expected ${expected}, got ${actual}. ` +
        "Not running it.",
    );
  }

  // Extract into a temporary directory and rename the result into place, so
  // a run that is interrupted, or a second shim running at the same time,
  // never sees a half-extracted binary.
  fs.mkdirSync(BINARY_DIR, { recursive: true });
  const staging = fs.mkdtempSync(path.join(BINARY_DIR, ".download-"));
  try {
    const tarballPath = path.join(staging, asset);
    fs.writeFileSync(tarballPath, tarball);
    // why: tar run as root (a sudo `npm install -g`) gives the files the
    // owner recorded in the tarball unless told not to, and that uid can be
    // anyone on this machine. GNU tar and bsdtar both take --no-same-owner.
    const tar = spawnSync(
      "tar",
      ["--no-same-owner", "-xzf", tarballPath, "-C", staging],
      { stdio: ["ignore", "ignore", "pipe"], timeout: TAR_TIMEOUT_MS },
    );
    if (tar.error || tar.status !== 0) {
      const reason = tar.error
        ? tar.error.message
        : String(tar.stderr).trim() || `exit status ${tar.status}`;
      throw new Error(`extracting ${asset} with tar failed: ${reason}`);
    }
    if (!fs.existsSync(path.join(staging, name, "voidwire"))) {
      throw new Error(`${asset} has no ${name}/voidwire`);
    }
    try {
      fs.renameSync(path.join(staging, name), path.join(BINARY_DIR, name));
    } catch (err) {
      // Another shim may have put it in place first.
      if (!fs.existsSync(binary)) {
        throw err;
      }
    }
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
  return binary;
}

// Runs the binary with this process's arguments and stdio, passes signals
// on to it, and exits the way it exited.
function run(binary) {
  const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
  const forward = (signal) => child.kill(signal);
  for (const signal of FORWARDED_SIGNALS) {
    process.on(signal, forward);
  }
  child.on("error", (err) => {
    console.error(`voidwire: can't run ${binary}: ${err.message}`);
    process.exit(1);
  });
  child.on("exit", (code, signal) => {
    if (signal) {
      for (const forwarded of FORWARDED_SIGNALS) {
        process.removeListener(forwarded, forward);
      }
      process.kill(process.pid, signal);
      // Only reached if the signal doesn't end this process.
      process.exit(128 + (os.constants.signals[signal] || 0));
    }
    process.exit(code);
  });
}

// The postinstall script: fetch the binary now if possible. A failure is not
// an error here; the first run tries again and reports it.
async function postinstall() {
  try {
    await ensureBinary();
  } catch (err) {
    console.error(`voidwire: binary not installed yet: ${err.message}`);
  }
}

async function main() {
  let binary;
  try {
    binary = await ensureBinary();
  } catch (err) {
    console.error(`voidwire: ${err.message}`);
    process.exit(1);
  }
  run(binary);
}

if (require.main === module) {
  main();
}

module.exports = { TARGETS, postinstall };
