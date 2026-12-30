#!/usr/bin/env node
/**
 * voidwire (alias vw): one CLI for both ends of a tunnel.
 * Server side: serve, link, devices, revoke, rotate-route, status, audit, service.
 * Client side: connect, probe, whoami.
 */
import { parseArgs } from "node:util";
import { WebSocket } from "ws";
import { createInterface } from "node:readline/promises";
import { parseTunnelLink } from "../protocol/offer.js";
import {
  formatRelay,
  isPaseoRelay,
  parseRelay,
  PASEO_RELAY_NOTICE,
  RELAY_GUIDE_URL,
  type RelayConfig,
} from "../protocol/relay.js";
import { openTunnelWire, type TunnelSocket } from "../client/wire-client.js";
import { listen } from "../client/listen.js";
import { clientHome, loadOrCreateDevice } from "../client/device.js";
import {
  findTunnel,
  NO_RELAY_MESSAGE,
  loadOrCreateConfig,
  loadConfig,
  generateRoute,
  mintEnrollmentLink,
  revokeDevice,
  updateConfig,
  validateTarget,
  isValidTunnelName,
  setTunnelBandwidth,
} from "../server/config.js";
import { defaultHome, keyFingerprint, loadOrCreateKeyPair } from "../server/keys.js";
import { VoidwireServer, ServerAlreadyRunningError, type SessionLogger } from "../server/index.js";
import { configPath } from "../server/config.js";
import { appendAudit, readAudit } from "../server/store.js";
import { formatRate, parseRate } from "../shared/rate-limit.js";
import {
  renderServiceFile,
  serverServiceSpec,
  writeServiceFile,
  type ServiceKind,
} from "../server/service.js";

const HELP = `voidwire (alias: vw) — end-to-end encrypted TCP tunnels through an untrusted relay

Host the app (server):
  voidwire serve [--port <port> [--name web] [--host 127.0.0.1] [--bandwidth 2m]]
                 [--relay wss://relay.example.com] [--home DIR] [--link]
  voidwire link --name <tunnel> [--ttl 600] [--label TEXT] [--home DIR]
  voidwire devices --name <tunnel> [--home DIR]
  voidwire revoke --name <tunnel> --device <deviceId> [--home DIR]
  voidwire rotate-route [--home DIR]
  voidwire status [--home DIR]
  voidwire audit [--limit 20] [--home DIR]
  voidwire service [--name <tunnel> --port <port> [--host H] [--bandwidth 2m]] [--systemd|--launchd]
                   [--print|--install] [--home DIR]

Reach the app (client):
  voidwire connect <voidwire://v1#...> [--port 0] [--host 127.0.0.1] [--channels 1] [--client-home DIR]
  voidwire probe <link> [--client-home DIR]     handshake only, prints the limits, then exits
  voidwire whoami [--client-home DIR]

The server keeps an outbound connection to the relay you choose (--relay, $VOIDWIRE_RELAY,
the relay saved in the home, or a prompt in a terminal) on a self-proving rt-* route; the
app it exposes stays on loopback or private addresses.
Server state lives in SQLite at <home>/voidwire.sqlite (home: --home, $VOIDWIRE_HOME,
or ~/.voidwire). One server runs per home and serves every tunnel registered there;
\`serve --port N --name T\` registers (or updates) tunnel T first, and if a server is
already running for the home it picks T up and the command exits.

On the client, the first connect with a pairing link creates an Ed25519 device key
(<client home>/device.json, mode 0600; --client-home, $VOIDWIRE_CLIENT_HOME, or
~/.voidwire-client) and uses up the link's single-use code. Later connects sign a
fresh challenge with that key and need no code.

  serve/service --port   the local app's port;  connect --port   the local port to listen on
  --bandwidth RATE       per-direction cap for the tunnel: 512k, 2m, 8mbit, bytes/s, or 0/off
  service                writes one systemd user unit (Linux) or launchd LaunchAgent (macOS)
                         per home that keeps \`voidwire serve\` running for all its tunnels;
                         --port/--name register a tunnel on --install. --install writes the
                         file and prints the activation commands.
`;

const logger: SessionLogger = {
  debug: () => {},
  info: (message, meta) => console.log(JSON.stringify({ ts: new Date().toISOString(), level: "info", message, ...meta })),
  warn: (message, meta) => console.warn(JSON.stringify({ ts: new Date().toISOString(), level: "warn", message, ...meta })),
};

function fail(message: string): never {
  console.error(`error: ${message}`);
  process.exit(1);
}

function parseBandwidth(value: string | undefined): number | null | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "0" || lower === "off" || lower === "none" || lower === "unlimited") return null;
  const rate = parseRate(value);
  if (rate === null) fail(`invalid --bandwidth "${value}" (try 512k, 2m, 8mbit, or off)`);
  return rate;
}

/** --ttl in whole seconds, 30-86400; anything else is an error, never the default. */
function parseTtl(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const ttl = Number(value.trim());
  if (!/^\d+$/.test(value.trim()) || ttl < 30 || ttl > 86400) {
    fail(`invalid --ttl "${value}" (whole seconds from 30 to 86400)`);
  }
  return ttl;
}

interface TunnelRegistration {
  name: string;
  targetHost: string;
  port: number;
  bandwidth: number | null | undefined;
}

/** Validate --name/--host/--port/--bandwidth; null when --port is absent. */
function tunnelRegistration(values: {
  port?: string;
  name?: string;
  host?: string;
  bandwidth?: string;
}): TunnelRegistration | null {
  if (!values.port) {
    if (values.host || values.bandwidth) fail("--host and --bandwidth need --port");
    return null;
  }
  const port = Number(values.port);
  const name = values.name ?? "web";
  const targetHost = values.host ?? "127.0.0.1";
  if (!isValidTunnelName(name)) fail("invalid tunnel name (lowercase letters, digits, _ and -)");
  const targetError = validateTarget(targetHost, port);
  if (targetError) fail(targetError);
  return { name, targetHost, port, bandwidth: parseBandwidth(values.bandwidth) };
}

/**
 * Register or update a tunnel (and optionally the relay) against the latest
 * saved state: a running server or another CLI may have written since.
 */
function registerTunnel(home: string, tunnel: TunnelRegistration | null, relay: RelayConfig | undefined): void {
  loadOrCreateConfig(home);
  if (!tunnel && !relay) return;
  updateConfig(home, (latest) => {
    if (relay) latest.relay = { ...relay };
    if (!tunnel) return;
    const existing = findTunnel(latest, tunnel.name);
    if (existing) {
      existing.targetHost = tunnel.targetHost;
      existing.targetPort = tunnel.port;
    } else {
      latest.tunnels[tunnel.name] = {
        targetHost: tunnel.targetHost,
        targetPort: tunnel.port,
        createdAt: new Date().toISOString(),
        devices: [],
        enrollmentCodes: [],
      };
    }
    if (tunnel.bandwidth !== undefined) setTunnelBandwidth(latest, tunnel.name, tunnel.bandwidth);
  });
  if (tunnel && tunnel.bandwidth !== undefined) {
    appendAudit(home, {
      event: tunnel.bandwidth === null ? "bandwidth_cleared" : "bandwidth_set",
      tunnel: tunnel.name,
      detail: tunnel.bandwidth === null ? null : `${tunnel.bandwidth} B/s`,
    });
  }
}

const PASEO_NOT_INTERACTIVE =
  "Paseo's public relay is only for short tests from a terminal, never for a service, Docker or " +
  `anything left running. Run your own relay (see ${RELAY_GUIDE_URL}) and pass --relay wss://relay.example.com.`;

function parseRelayOrFail(input: string, source: string): RelayConfig {
  try {
    return parseRelay(input);
  } catch (error) {
    fail(`${source}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** --relay, then $VOIDWIRE_RELAY, then the relay saved in the home; undefined when none is set. */
function givenRelay(home: string, flag: string | undefined): RelayConfig | undefined {
  if (flag) return parseRelayOrFail(flag, "--relay");
  const env = process.env.VOIDWIRE_RELAY?.trim();
  if (env) return parseRelayOrFail(env, "VOIDWIRE_RELAY");
  return loadConfig(home)?.relay;
}

const interactive = () => Boolean(process.stdin.isTTY && process.stdout.isTTY);

/** Ask in the terminal until the answer is a relay voidwire can use (or the user gives up). */
async function promptForRelay(home: string): Promise<RelayConfig> {
  console.log(`No relay is set for ${home}.`);
  console.log(`voidwire needs a relay you run: Paseo's open-source relay works, see ${RELAY_GUIDE_URL}`);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const answer = (
        await rl.question('Relay address (wss://relay.example.com or host:port), or "paseo" for a short test on Paseo\'s public relay: ')
      ).trim();
      if (!answer) break;
      try {
        return parseRelay(answer);
      } catch (error) {
        console.log(error instanceof Error ? error.message : String(error));
      }
    }
  } finally {
    rl.close();
  }
  fail(NO_RELAY_MESSAGE);
}

/**
 * The relay `serve` runs on. Paseo's public relay is allowed only when a person
 * is at the terminal, and they are told what it is every time.
 */
async function relayForServe(home: string, flag: string | undefined): Promise<RelayConfig> {
  let relay = givenRelay(home, flag);
  if (!relay) {
    if (!interactive()) fail(NO_RELAY_MESSAGE);
    relay = await promptForRelay(home);
  }
  if (isPaseoRelay(relay)) {
    if (!interactive()) fail(PASEO_NOT_INTERACTIVE);
    console.warn(`warning: ${PASEO_RELAY_NOTICE}`);
  }
  return relay;
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h") {
    console.log(HELP);
    return;
  }
  const { values, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      port: { type: "string", short: "p" },
      name: { type: "string", short: "n" },
      host: { type: "string" },
      relay: { type: "string" },
      home: { type: "string" },
      ttl: { type: "string" },
      label: { type: "string" },
      device: { type: "string" },
      bandwidth: { type: "string", short: "b" },
      limit: { type: "string" },
      systemd: { type: "boolean" },
      launchd: { type: "boolean" },
      print: { type: "boolean" },
      install: { type: "boolean" },
      link: { type: "boolean" },
      channels: { type: "string", short: "c" },
      "client-home": { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (CLIENT_COMMANDS.has(command)) {
    await clientCommand(command, positionals, values);
    return;
  }
  if (positionals.length > 0) fail(`unexpected argument "${positionals[0]}" (try --help)`);
  const home = values.home ?? defaultHome();

  if (command === "serve") {
    const registration = tunnelRegistration(values);
    loadOrCreateConfig(home);
    const relay = await relayForServe(home, values.relay);
    registerTunnel(home, registration, relay);
    const config = loadConfig(home)!;
    const names = Object.keys(config.tunnels);
    if (names.length === 0) fail("no tunnels registered; pass --port <port> [--name web]");
    const identity = loadOrCreateKeyPair(home);
    for (const name of names) {
      const t = config.tunnels[name]!;
      const cap = t.bandwidthBps ? `${formatRate(t.bandwidthBps)}/s each direction` : "none";
      console.log(`tunnel "${name}" -> ${t.targetHost}:${t.targetPort}  bandwidth cap ${cap}`);
    }
    console.log(`relay  ${formatRelay(relay)} route ${config.route.routeId}`);
    console.log(`server key fingerprint ${identity.fingerprint}`);
    console.log(`state ${configPath(home)}`);

    if (values.link) {
      const linkName = registration?.name ?? values.name ?? (names.length === 1 ? names[0]! : undefined);
      if (!linkName) fail("--link needs --name when several tunnels are registered");
      const minted = mintEnrollmentLink(config, home, linkName, { publicKeyB64: identity.publicKeyB64 });
      console.log(`pairing link for "${linkName}" (single use, expires ${minted.expiresAt}):`);
      console.log(minted.link);
    }

    const server = new VoidwireServer({ home, logger });
    try {
      server.start();
    } catch (error) {
      if (!(error instanceof ServerAlreadyRunningError)) throw error;
      // It re-reads the store on every handshake, so the tunnels above are live.
      console.log(`${error.message}; it serves the tunnels above.`);
      if (values.relay) console.log("it moves to the new relay within a few seconds.");
      return;
    }
    process.on("SIGINT", () => void shutdown(server));
    process.on("SIGTERM", () => void shutdown(server));
    return;
  }

  if (command === "link") {
    if (!values.name) fail("--name is required");
    const config = loadConfig(home);
    if (!config) fail(`no state at ${configPath(home)}; run "voidwire serve" first`);
    const identity = loadOrCreateKeyPair(home);
    const ttl = parseTtl(values.ttl);
    const minted = mintEnrollmentLink(config, home, values.name, {
      publicKeyB64: identity.publicKeyB64,
      ...(ttl !== undefined ? { ttlSeconds: ttl } : {}),
      ...(values.label ? { label: values.label } : {}),
    });
    appendAudit(home, {
      event: "enrollment_code_minted",
      tunnel: values.name,
      detail: `expires ${minted.expiresAt}${values.label ? ` (${values.label})` : ""}`,
    });
    console.log(`expires ${minted.expiresAt} (single use)`);
    console.log(minted.link);
    return;
  }

  if (command === "devices") {
    if (!values.name) fail("--name is required");
    const config = loadConfig(home);
    const tunnel = config ? findTunnel(config, values.name) : undefined;
    if (!config || !tunnel) fail(`unknown tunnel "${values.name}"`);
    const now = Date.now();
    for (const d of tunnel.devices) console.log(`${d.deviceId}  ${d.publicKeyB64}  ${d.addedAt}${d.label ? `  (${d.label})` : ""}`);
    for (const c of tunnel.enrollmentCodes) {
      if (Date.parse(c.expiresAt) > now) console.log(`pending enrollment code  expires ${c.expiresAt}${c.label ? `  (${c.label})` : ""}`);
    }
    if (tunnel.devices.length === 0 && tunnel.enrollmentCodes.length === 0) console.log("(no devices)");
    return;
  }

  if (command === "revoke") {
    if (!values.name || !values.device) fail("--name and --device are required");
    const config = loadConfig(home);
    if (!config || !findTunnel(config, values.name)) fail(`unknown tunnel "${values.name}"`);
    if (!revokeDevice(home, values.name, values.device)) fail("device not found");
    appendAudit(home, { event: "device_revoked", tunnel: values.name, deviceId: values.device });
    console.log(`revoked ${values.device} from tunnel "${values.name}"`);
    return;
  }

  if (command === "rotate-route") {
    loadOrCreateConfig(home);
    const { old, next } = updateConfig(home, (latest) => {
      const previous = latest.route.routeId;
      latest.route = generateRoute();
      return { old: previous, next: latest.route.routeId };
    });
    appendAudit(home, { event: "route_rotated", detail: `${old} -> ${next}` });
    console.log(`route rotated: ${old} -> ${next}`);
    console.log("existing pairing links are invalid; mint new ones with `voidwire link`");
    console.log("a running server picks this up within a couple of seconds and reconnects");
    return;
  }

  if (command === "status") {
    const config = loadConfig(home);
    if (!config) fail(`no state at ${configPath(home)}`);
    const identity = loadOrCreateKeyPair(home);
    console.log(`home        ${home}`);
    console.log(`state       ${configPath(home)} (SQLite)`);
    console.log(`relay       ${config.relay ? formatRelay(config.relay) : "not set (voidwire serve --relay ...)"}`);
    console.log(`route       ${config.route.routeId} (rotated ${config.route.rotatedAt})`);
    console.log(`fingerprint ${identity.fingerprint}`);
    for (const [name, t] of Object.entries(config.tunnels)) {
      const now = Date.now();
      const codes = t.enrollmentCodes.filter((c) => Date.parse(c.expiresAt) > now).length;
      const cap = t.bandwidthBps ? `  cap ${formatRate(t.bandwidthBps)}/s` : "";
      console.log(`tunnel ${name}  -> ${t.targetHost}:${t.targetPort}  devices ${t.devices.length}  pending codes ${codes}${cap}`);
    }
    return;
  }

  if (command === "audit") {
    const limit = values.limit ? Number(values.limit) : 20;
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) fail("--limit must be 1-1000");
    const entries = readAudit(home, limit);
    if (entries.length === 0) {
      console.log("(no audit entries)");
      return;
    }
    for (const e of entries) {
      console.log(`${e.at}  ${e.event}${e.tunnel ? `  tunnel=${e.tunnel}` : ""}${e.deviceId ? `  device=${e.deviceId}` : ""}${e.detail ? `  ${e.detail}` : ""}`);
    }
    return;
  }

  if (command === "service") {
    if (values.systemd && values.launchd) fail("pick one of --systemd or --launchd");
    const kind: ServiceKind | undefined = values.systemd ? "systemd" : values.launchd ? "launchd" : undefined;
    const registration = tunnelRegistration(values);
    // A service runs unattended and for good: it needs a relay up front, never Paseo's.
    const relay = givenRelay(home, values.relay);
    if (!relay) fail(NO_RELAY_MESSAGE);
    if (isPaseoRelay(relay)) fail(PASEO_NOT_INTERACTIVE);
    const spec = { ...serverServiceSpec(home), ...(kind ? { kind } : {}) };
    if (values.install) {
      registerTunnel(home, registration, relay);
      if (registration) {
        console.log(`registered tunnel "${registration.name}" -> ${registration.targetHost}:${registration.port}`);
      }
      const result = writeServiceFile(spec);
      console.log(`wrote ${result.path} (${result.kind}); it serves every tunnel registered in ${spec.home}`);
      console.log("activate with:");
      for (const c of result.commands) console.log(`  ${c}`);
      return;
    }
    const rendered = renderServiceFile(spec);
    if (registration) {
      console.log(`# --install also registers tunnel "${registration.name}" -> ${registration.targetHost}:${registration.port}`);
    }
    console.log(`# ${rendered.path}`);
    console.log(rendered.content);
    return;
  }

  fail(`unknown command "${command}" (try --help)`);
}

const CLIENT_COMMANDS = new Set(["connect", "probe", "whoami"]);

/** Relay sockets for the client: ciphertext doesn't compress, so don't negotiate deflate. */
const relaySocket = (url: string): TunnelSocket =>
  new WebSocket(url, { perMessageDeflate: false }) as unknown as TunnelSocket;

async function clientCommand(
  command: string,
  positionals: string[],
  values: { port?: string; host?: string; channels?: string; "client-home"?: string },
): Promise<void> {
  const home = values["client-home"] ?? clientHome();
  if (command === "whoami") {
    const device = loadOrCreateDevice(home);
    console.log(`deviceId    ${device.deviceId}`);
    console.log(`publicKey   ${device.publicKeyB64}`);
    return;
  }

  const link = positionals[0];
  if (!link) fail("missing pairing link (voidwire://v1#...)");
  if (positionals.length > 1) fail(`unexpected argument "${positionals[1]}" (try --help)`);
  const offer = parseTunnelLink(link);
  if (isPaseoRelay(offer.relay)) console.warn(`warning: ${PASEO_RELAY_NOTICE}`);
  console.log(`server key fingerprint ${keyFingerprint(Buffer.from(offer.serverPublicKeyB64, "base64"))}`);
  console.log(`tunnel ${offer.tunnel}${offer.label ? ` (${offer.label})` : ""} via ${offer.relay.useTls ? "wss" : "ws"}://${offer.relay.endpoint}`);
  const device = loadOrCreateDevice(home);

  if (command === "probe") {
    const wire = await openTunnelWire(offer, { device, createSocket: relaySocket });
    console.log(`tunnel ready: ${JSON.stringify(wire.ready)}`);
    wire.close();
    return;
  }

  const channels = values.channels ? Number(values.channels) : 1;
  if (!Number.isInteger(channels) || channels < 1 || channels > 8) {
    fail("--channels must be an integer from 1 to 8");
  }
  const listener = await listen(offer, {
    device,
    localHost: values.host ?? "127.0.0.1",
    localPort: values.port ? Number(values.port) : 0,
    channels,
    createSocket: relaySocket,
    logger: {
      info: (message, meta) => console.log(JSON.stringify({ ts: new Date().toISOString(), message, ...meta })),
      warn: (message, meta) => console.warn(JSON.stringify({ ts: new Date().toISOString(), message, ...meta })),
    },
  });
  console.log(`listening on ${listener.host}:${listener.port} -> tunnel "${offer.tunnel}" (up to ${channels} relay channel${channels === 1 ? "" : "s"}, opened on demand)`);
  console.log(`connect your app to http://${listener.host}:${listener.port}/ (or tcp ${listener.host}:${listener.port})`);
  const stop = () => void listener.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

async function shutdown(server: VoidwireServer): Promise<void> {
  await server.stop();
  process.exit(0);
}

main().catch((error) => fail(error instanceof Error ? error.message : String(error)));
