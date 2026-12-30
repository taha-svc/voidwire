/**
 * OS service packaging: render and (optionally) install a systemd user unit
 * (Linux) or a launchd LaunchAgent (macOS) that keeps `voidwire serve` running.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { defaultHome } from "./keys.js";

export type ServiceKind = "systemd" | "launchd";

export interface ServiceSpec {
  /** Tunnel name; used in the unit/agent label and log file names. */
  name: string;
  nodePath: string;
  /** Absolute path to dist/cli/voidwire.js (or any executable script). */
  cliPath: string;
  /** VOIDWIRE_HOME for the daemon. */
  home: string;
  /** Arguments after the script, normally ["serve", "--port", "3000", "--name", "web"]. */
  args: string[];
  env?: Record<string, string>;
  kind?: ServiceKind;
}

/**
 * Service name for the server of a home: "server" for the default home,
 * "server-<hash>" for any other. One home is one relay route, and the relay
 * allows only one server per route, so services are per home, not per tunnel.
 */
export function serviceNameForHome(home: string): string {
  const abs = resolve(home);
  if (abs === resolve(defaultHome())) return "server";
  return `server-${createHash("sha256").update(abs).digest("hex").slice(0, 8)}`;
}

/** The service that keeps `voidwire serve` running for `home`, serving every registered tunnel. */
export function serverServiceSpec(home: string, options: { cliPath?: string } = {}): ServiceSpec {
  const abs = resolve(home);
  return {
    name: serviceNameForHome(abs),
    nodePath: process.execPath,
    cliPath: options.cliPath ?? builtCliPath("voidwire.js"),
    home: abs,
    args: ["serve", "--home", abs],
  };
}

export function defaultServiceKind(platform: NodeJS.Platform = process.platform): ServiceKind {
  return platform === "darwin" ? "launchd" : "systemd";
}

function quoteExec(arg: string): string {
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(arg)) return arg;
  return `"${arg.replace(/(["\\])/g, "\\$1")}"`;
}

function xmlEscape(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function serviceLabel(name: string): string {
  return `dev.voidwire.${name.replace(/[^a-z0-9_-]/gi, "-")}`;
}

export function systemdUnitPath(name: string, env: NodeJS.ProcessEnv = process.env): string {
  const base = env.XDG_CONFIG_HOME || join(env.HOME || homedir(), ".config");
  return join(base, "systemd", "user", `voidwire-${name}.service`);
}

export function launchdPlistPath(name: string, env: NodeJS.ProcessEnv = process.env): string {
  return join(env.HOME || homedir(), "Library", "LaunchAgents", `${serviceLabel(name)}.plist`);
}

/** systemd user unit. `Restart=always` keeps the relay connection up across crashes. */
export function renderSystemdUnit(spec: ServiceSpec): string {
  const exec = [spec.nodePath, spec.cliPath, ...spec.args].map(quoteExec).join(" ");
  const env = {
    VOIDWIRE_HOME: spec.home,
    ...(spec.env ?? {}),
  };
  const envLines = Object.entries(env)
    .map(([key, value]) => `Environment=${quoteExec(`${key}=${value}`)}`)
    .join("\n");
  return `[Unit]
Description=voidwire "${spec.name}" (end-to-end encrypted tunnel server)
Documentation=https://github.com/taha-svc/voidwire
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${exec}
${envLines}
Restart=always
RestartSec=3
# Hardening: the daemon only needs its state directory and outbound network.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${quoteExec(spec.home)}
LimitNOFILE=4096

[Install]
WantedBy=default.target
`;
}

/** launchd LaunchAgent plist. `KeepAlive` restarts the daemon; logs go to VOIDWIRE_HOME. */
export function renderLaunchdPlist(spec: ServiceSpec): string {
  const label = serviceLabel(spec.name);
  const args = [spec.nodePath, spec.cliPath, ...spec.args];
  const env = {
    VOIDWIRE_HOME: spec.home,
    ...(spec.env ?? {}),
  };
  const logDir = join(spec.home, "logs");
  const envXml = Object.entries(env)
    .map(([k, v]) => `      <key>${xmlEscape(k)}</key>\n      <string>${xmlEscape(v)}</string>`)
    .join("\n");
  const argsXml = args.map((a) => `      <string>${xmlEscape(a)}</string>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${xmlEscape(label)}</string>
    <key>ProgramArguments</key>
    <array>
${argsXml}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
${envXml}
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${xmlEscape(join(logDir, `${spec.name}.out.log`))}</string>
    <key>StandardErrorPath</key>
    <string>${xmlEscape(join(logDir, `${spec.name}.err.log`))}</string>
</dict>
</plist>
`;
}

export function renderServiceFile(spec: ServiceSpec): { kind: ServiceKind; path: string; content: string } {
  const kind = spec.kind ?? defaultServiceKind();
  if (kind === "launchd") {
    return { kind, path: launchdPlistPath(spec.name), content: renderLaunchdPlist(spec) };
  }
  return { kind, path: systemdUnitPath(spec.name), content: renderSystemdUnit(spec) };
}

/** Activation commands to print after writing the file (never run automatically). */
export function activationCommands(kind: ServiceKind, path: string): string[] {
  if (kind === "launchd") {
    return [
      `launchctl bootout gui/$(id -u) ${path} 2>/dev/null || true`,
      `launchctl bootstrap gui/$(id -u) ${path}`,
    ];
  }
  return [
    "systemctl --user daemon-reload",
    `systemctl --user enable --now ${path.split("/").pop()}`,
    "# optional, to start at boot without an active login session: loginctl enable-linger $USER",
  ];
}

export interface InstallServiceResult {
  kind: ServiceKind;
  path: string;
  commands: string[];
}

/** Write the unit/plist file. Caller decides whether to run the returned commands. */
export function writeServiceFile(spec: ServiceSpec): InstallServiceResult {
  const rendered = renderServiceFile(spec);
  mkdirSync(dirname(rendered.path), { recursive: true });
  mkdirSync(spec.home, { recursive: true, mode: 0o700 });
  // launchd doesn't create the directories of StandardOutPath/StandardErrorPath.
  if (rendered.kind === "launchd") mkdirSync(join(spec.home, "logs"), { recursive: true, mode: 0o700 });
  writeFileSync(rendered.path, rendered.content, { mode: 0o644 });
  return { kind: rendered.kind, path: rendered.path, commands: activationCommands(rendered.kind, rendered.path) };
}

/**
 * The built CLI a service file should run. Installed or built, this module is
 * dist/server/service.js and the CLI is dist/cli/<entry>. Run from source
 * (`pnpm voidwire service`, src/ through tsx) there is no src/cli/<entry>.js,
 * so use the repo's dist/ build, and refuse rather than write a unit for a
 * script that doesn't exist.
 */
export function builtCliPath(entry: string, moduleUrl: string = import.meta.url): string {
  const here = dirname(fileURLToPath(moduleUrl));
  const sibling = resolve(here, "..", "cli", entry);
  if (existsSync(sibling)) return sibling;
  const built = resolve(here, "..", "..", "dist", "cli", entry);
  if (existsSync(built)) return built;
  throw new Error(`Service files run the built CLI and ${built} does not exist; run "pnpm build" first`);
}
