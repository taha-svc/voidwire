/**
 * Relay endpoints. voidwire never picks a relay for you: the operator names one
 * (their own, typically Paseo's open-source relay, see deploy/relay/), and
 * Paseo's public relay is only an explicit, test-only choice ("paseo").
 *
 * Portable: no Node APIs, so clients in a browser can use it too.
 */

export interface RelayConfig {
  /** host:port, IPv6 hosts in brackets. */
  endpoint: string;
  useTls: boolean;
}

/**
 * Paseo's public relay. It is Paseo's free service for Paseo clients, with
 * fair-use limits; voidwire uses it only when asked to, for short tests.
 */
export const PASEO_PUBLIC_RELAY: Readonly<RelayConfig> = Object.freeze({
  endpoint: "relay.paseo.sh:443",
  useTls: true,
});

const PASEO_PUBLIC_RELAY_HOST = "relay.paseo.sh";

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Split "host:port" or "[v6]:port" (port optional). Host comes back without brackets, lowercased. */
function splitHostPort(input: string): { host: string; port: number | null } {
  const v6 = /^\[([0-9a-f:.]+)\](?::(\d+))?$/.exec(input);
  if (v6) return { host: v6[1]!, port: v6[2] === undefined ? null : Number(v6[2]) };
  const named = /^([^:[\]]+)(?::(\d+))?$/.exec(input);
  if (!named) throw new Error(`Invalid relay address "${input}"`);
  return { host: named[1]!, port: named[2] === undefined ? null : Number(named[2]) };
}

function ipv4Octets(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  return octets.every((n) => n <= 255) ? octets : null;
}

function isLoopbackHost(host: string): boolean {
  if (host === "localhost" || host === "::1") return true;
  return ipv4Octets(host)?.[0] === 127;
}

/** Loopback or private address literal: the only hosts a plain ws:// relay may use. */
function isLocalNetworkHost(host: string): boolean {
  if (isLoopbackHost(host)) return true;
  const v4 = ipv4Octets(host);
  if (v4) {
    const [a, b] = v4 as [number, number];
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  return host.includes(":") && /^f[cd]/.test(host);
}

function endpointOf(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

/**
 * Read a relay as the user typed it: "paseo", "wss://relay.example.com[:port]",
 * "https://...", "relay.example.com[:port]" (TLS), "ws://<loopback or private
 * IP>[:port]" or a bare loopback "127.0.0.1:4000" (no TLS). The relay must
 * answer at /ws on the root of its host, so a path is refused.
 */
export function parseRelay(input: string): RelayConfig {
  const text = input.trim().toLowerCase();
  if (!text) throw new Error("Relay is empty; give an address like wss://relay.example.com");
  if (text === "paseo") return { ...PASEO_PUBLIC_RELAY };

  let useTls: boolean | null = null;
  let rest = text;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//.exec(text);
  if (scheme) {
    const name = scheme[1];
    if (name === "wss" || name === "https") useTls = true;
    else if (name === "ws" || name === "http") useTls = false;
    else throw new Error(`Unsupported relay scheme "${name}://"; use wss://host[:port]`);
    rest = text.slice(scheme[0].length);
  }
  const slash = rest.indexOf("/");
  if (slash !== -1) {
    if (rest.slice(slash) !== "/") {
      throw new Error("A relay address can't have a path: the relay must answer at /ws on the root of its host");
    }
    rest = rest.slice(0, slash);
  }

  const { host, port: givenPort } = splitHostPort(rest);
  const isIp = ipv4Octets(host) !== null || host.includes(":");
  if (!isIp && !HOSTNAME.test(host)) throw new Error(`Invalid relay host "${host}"`);
  if (givenPort !== null && (!Number.isInteger(givenPort) || givenPort < 1 || givenPort > 65535)) {
    throw new Error(`Invalid relay port ${givenPort}`);
  }
  if (useTls === null) useTls = !isLoopbackHost(host);
  if (!useTls && !isLocalNetworkHost(host)) {
    throw new Error(
      `Plain ws:// is only for relays on loopback or private addresses; use wss://${host}${givenPort ? `:${givenPort}` : ""}`,
    );
  }
  const port = givenPort ?? (useTls ? 443 : 80);
  if (host === PASEO_PUBLIC_RELAY_HOST && useTls && port === 443) return { ...PASEO_PUBLIC_RELAY };
  return { endpoint: endpointOf(host, port), useTls };
}

/** True for Paseo's public relay, on any port. */
export function isPaseoRelay(relay: Pick<RelayConfig, "endpoint">): boolean {
  try {
    return splitHostPort(relay.endpoint.trim().toLowerCase()).host === PASEO_PUBLIC_RELAY_HOST;
  } catch {
    return false;
  }
}

/** The relay as a URL people recognise, e.g. "wss://relay.example.com:443". */
export function formatRelay(relay: RelayConfig): string {
  return `${relay.useTls ? "wss" : "ws"}://${relay.endpoint}`;
}

/** How to run your own relay (Paseo's open-source relay behind Caddy). */
export const RELAY_GUIDE_URL = "https://github.com/taha-svc/voidwire/tree/main/deploy/relay";

/** What to tell someone who chose Paseo's public relay. */
export const PASEO_RELAY_NOTICE =
  "Using Paseo's public relay (relay.paseo.sh). It is Paseo's free service for Paseo clients, " +
  "under fair-use limits: use it only for short tests, and run your own relay for anything else " +
  `(see ${RELAY_GUIDE_URL}). voidwire is not affiliated with Paseo.`;
