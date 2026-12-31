// Tests for the npm shim and prepare.mjs against a local HTTP server that
// serves fake release tarballs (a small shell script named voidwire).
// Run with: node --test npm/test/voidwire.test.mjs (Node 18 and newer)
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const npmDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const { TARGETS } = createRequire(import.meta.url)("../bin/voidwire.js");
const hostTarget = TARGETS[`${process.platform} ${process.arch}`];
const skip = hostTarget ? false : `no release target for ${process.platform}`;

const VERSION = "1.2.3";
const RUN_TIMEOUT_MS = 30_000;
// The owner the fake tarballs record. Real ones recorded the CI runner's
// uid, which isn't the installing user either.
const TARBALL_OWNER_ID = 4242;

const FAKE_VOIDWIRE = `#!/bin/sh
echo "fake voidwire:$*"
case "$1" in
  exit) exit "$2" ;;
  stdin) read -r line; echo "stdin:$line" ;;
  selfkill) kill -TERM $$ ;;
  wait)
    trap 'echo "got TERM"; exit 42' TERM
    echo ready
    i=0
    while [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    exit 1
    ;;
esac
`;

let workDir;
let server;
let baseUrl;
// Tarball bytes by URL path, and the paths the shim asked for.
const served = new Map();
const requests = [];

function assetName(target) {
  return `voidwire-${VERSION}-${target}.tar.gz`;
}

// tar flags that record TARBALL_OWNER_ID as the owner of every entry.
function tarballOwnerFlags() {
  const id = String(TARBALL_OWNER_ID);
  const version = execFileSync("tar", ["--version"], { encoding: "utf8" });
  return version.includes("GNU tar")
    ? [`--owner=${id}`, `--group=${id}`, "--numeric-owner"]
    : ["--uid", id, "--gid", id];
}

// Packs a release tarball as the contract describes and returns its bytes.
function packTarball(target, script) {
  const name = `voidwire-${VERSION}-${target}`;
  const staging = fs.mkdtempSync(path.join(workDir, "staging-"));
  const dir = path.join(staging, name);
  fs.mkdirSync(dir);
  for (const exe of ["voidwire", "vw"]) {
    fs.writeFileSync(path.join(dir, exe), script, { mode: 0o755 });
  }
  for (const doc of ["LICENSE", "NOTICE", "README.md"]) {
    fs.writeFileSync(path.join(dir, doc), `${doc}\n`);
  }
  const tarball = path.join(staging, `${name}.tar.gz`);
  execFileSync("tar", [
    ...tarballOwnerFlags(),
    "-czf",
    tarball,
    "-C",
    staging,
    name,
  ]);
  return fs.readFileSync(tarball);
}

function sha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

// A fresh copy of the npm package, prepared for VERSION.
function preparedPackage() {
  const dir = fs.mkdtempSync(path.join(workDir, "package-"));
  fs.mkdirSync(path.join(dir, "bin"));
  for (const file of ["package.json", "prepare.mjs", "bin/voidwire.js"]) {
    fs.copyFileSync(path.join(npmDir, file), path.join(dir, file));
  }
  execFileSync(process.execPath, [
    path.join(dir, "prepare.mjs"),
    VERSION,
    path.join(workDir, "SHA256SUMS"),
  ]);
  return dir;
}

function installedBinary(packageDir) {
  const name = `voidwire-${VERSION}-${hostTarget}`;
  return path.join(packageDir, "binary", name, "voidwire");
}

// Starts a process and collects its output; `onStdout` sees each chunk.
function run(command, args, { cwd, env = {}, input, onStdout, shell } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd,
      shell,
      env: { ...process.env, ...env },
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${command} ${args.join(" ")} timed out`));
    }, RUN_TIMEOUT_MS);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      onStdout?.(child, stdout);
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.stdin.end(input);
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

function runShim(packageDir, args, options = {}) {
  return run(
    process.execPath,
    [path.join(packageDir, "bin", "voidwire.js"), ...args],
    {
      ...options,
      env: { VOIDWIRE_DOWNLOAD_BASE: `${baseUrl}/good`, ...options.env },
    },
  );
}

before(async () => {
  if (skip) {
    return;
  }
  workDir = fs.mkdtempSync(path.join(os.tmpdir(), "voidwire-npm-test-"));
  let sums = "";
  for (const target of Object.values(TARGETS)) {
    const tarball = packTarball(target, FAKE_VOIDWIRE);
    served.set(`/good/v${VERSION}/${assetName(target)}`, tarball);
    sums += `${sha256(tarball)}  ${assetName(target)}\n`;
  }
  fs.writeFileSync(path.join(workDir, "SHA256SUMS"), sums);
  // Same layout, different script: only the checksum gives it away.
  served.set(
    `/tampered/v${VERSION}/${assetName(hostTarget)}`,
    packTarball(hostTarget, '#!/bin/sh\necho tampered\n'),
  );

  server = http.createServer((req, res) => {
    requests.push(req.url);
    const body = served.get(req.url);
    res.writeHead(body ? 200 : 404).end(body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  if (workDir) {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test("prepare.mjs writes checksums.json and the version", { skip }, () => {
  const packageDir = preparedPackage();
  const checksums = JSON.parse(
    fs.readFileSync(path.join(packageDir, "checksums.json"), "utf8"),
  );
  const expected = {};
  for (const target of Object.values(TARGETS)) {
    const urlPath = `/good/v${VERSION}/${assetName(target)}`;
    expected[assetName(target)] = sha256(served.get(urlPath));
  }
  assert.deepEqual(checksums, expected);
  const packageJson = JSON.parse(
    fs.readFileSync(path.join(packageDir, "package.json"), "utf8"),
  );
  assert.equal(packageJson.version, VERSION);
});

test("prepare.mjs refuses SHA256SUMS without every target", { skip }, async () => {
  const packageDir = preparedPackage();
  const partial = path.join(workDir, "SHA256SUMS.partial");
  const lines = fs.readFileSync(path.join(workDir, "SHA256SUMS"), "utf8");
  fs.writeFileSync(partial, lines.split("\n").slice(1).join("\n"));
  const result = await run(process.execPath, [
    path.join(packageDir, "prepare.mjs"),
    VERSION,
    partial,
  ]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /has no checksum for voidwire-1\.2\.3-/);
});

test("first run downloads, verifies, extracts and runs the binary", { skip }, async () => {
  const packageDir = preparedPackage();
  requests.length = 0;

  const first = await runShim(packageDir, ["exit", "7", "a b"]);
  assert.equal(first.stderr, "");
  assert.equal(first.stdout, "fake voidwire:exit 7 a b\n");
  assert.equal(first.code, 7);
  assert.deepEqual(requests, [`/good/v${VERSION}/${assetName(hostTarget)}`]);
  assert.ok(fs.existsSync(installedBinary(packageDir)));

  // The second run uses the extracted binary, and stdin reaches it.
  const second = await runShim(packageDir, ["stdin"], { input: "hello\n" });
  assert.equal(second.stdout, "fake voidwire:stdin\nstdin:hello\n");
  assert.equal(second.code, 0);
  assert.equal(requests.length, 1);
});

test("extracted files belong to the user who ran the shim", { skip }, async () => {
  const packageDir = preparedPackage();
  // A tar first on PATH that logs its arguments and runs the real one, so a
  // test run without root still shows whether the shim asks tar not to
  // restore the recorded owner. (tar run as root restores it by default.)
  const realTar = execFileSync("sh", ["-c", "command -v tar"], {
    encoding: "utf8",
  }).trim();
  const toolDir = fs.mkdtempSync(path.join(workDir, "tools-"));
  const tarArgsLog = path.join(toolDir, "tar-args");
  fs.writeFileSync(
    path.join(toolDir, "tar"),
    `#!/bin/sh\nprintf '%s\\n' "$@" > '${tarArgsLog}'\nexec '${realTar}' "$@"\n`,
    { mode: 0o755 },
  );

  const result = await runShim(packageDir, ["exit", "0"], {
    env: { PATH: `${toolDir}${path.delimiter}${process.env.PATH}` },
  });
  assert.equal(result.stderr, "");
  assert.equal(result.code, 0);
  const tarArgs = fs.readFileSync(tarArgsLog, "utf8").trim().split("\n");
  assert.ok(tarArgs.includes("--no-same-owner"), `tar ${tarArgs.join(" ")}`);
  const dir = path.dirname(installedBinary(packageDir));
  const files = [dir, ...fs.readdirSync(dir).map((f) => path.join(dir, f))];
  for (const file of files) {
    const { uid, gid } = fs.statSync(file);
    assert.equal(uid, process.getuid(), file);
    assert.notEqual(gid, TARBALL_OWNER_ID, file);
  }
});

test("a tampered tarball is refused", { skip }, async () => {
  const packageDir = preparedPackage();
  const result = await runShim(packageDir, ["exit", "0"], {
    env: { VOIDWIRE_DOWNLOAD_BASE: `${baseUrl}/tampered` },
  });
  assert.equal(result.code, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /checksum mismatch/);
  assert.ok(!fs.existsSync(path.join(packageDir, "binary")));
});

test("signals reach the binary and its signal death passes through", { skip }, async () => {
  const packageDir = preparedPackage();

  const forwarded = await runShim(packageDir, ["wait"], {
    onStdout: (child, stdout) => {
      if (stdout.includes("ready\n")) {
        child.kill("SIGTERM");
      }
    },
  });
  assert.equal(forwarded.stdout, "fake voidwire:wait\nready\ngot TERM\n");
  assert.equal(forwarded.code, 42);

  const killed = await runShim(packageDir, ["selfkill"]);
  assert.equal(killed.code, null);
  assert.equal(killed.signal, "SIGTERM");
});

test("the postinstall script fetches the binary and never fails", { skip }, async () => {
  const packageDir = preparedPackage();
  const { postinstall } = JSON.parse(
    fs.readFileSync(path.join(packageDir, "package.json"), "utf8"),
  ).scripts;

  const offline = await run(postinstall, [], {
    cwd: packageDir,
    shell: true,
    env: { VOIDWIRE_DOWNLOAD_BASE: `${baseUrl}/missing` },
  });
  assert.equal(offline.code, 0);
  assert.match(offline.stderr, /HTTP 404/);
  assert.ok(!fs.existsSync(installedBinary(packageDir)));

  const online = await run(postinstall, [], {
    cwd: packageDir,
    shell: true,
    env: { VOIDWIRE_DOWNLOAD_BASE: `${baseUrl}/good` },
  });
  assert.equal(online.code, 0);
  assert.equal(online.stderr, "");
  assert.ok(fs.existsSync(installedBinary(packageDir)));

  requests.length = 0;
  const result = await runShim(packageDir, ["exit", "3"]);
  assert.equal(result.code, 3);
  assert.equal(requests.length, 0);
});
