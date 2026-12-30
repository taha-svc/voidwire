/**
 * Pairing link for a voidwire tunnel:
 *
 *   voidwire://v1#<base64url(JSON)>
 *
 * The fragment is never sent in HTTP requests. It carries the server identity pin
 * (X25519 static public key), the self-proving relay route id (rt-*), the tunnel
 * name, and — for a fresh pairing — a single-use, short-lived enrollment code.
 */
import { base64UrlToBytes, bytesToBase64Url, utf8 } from "../shared/encoding.js";

export interface TunnelOffer {
  v: 1;
  relay: { endpoint: string; useTls: boolean };
  serverId: string;
  serverPublicKeyB64: string;
  tunnel: string;
  /** Single-use enrollment code. Absent once the device holds a key. */
  code?: string;
  label?: string;
}

const ROUTE_ID_PATTERN = /^rt-[a-z2-7]{52}$/;
const LINK_PREFIX = "voidwire://v1#";

export function parseTunnelLink(input: string): TunnelOffer {
  const trimmed = input.trim();
  const index = trimmed.indexOf("#");
  if (index === -1) throw new Error("Invalid tunnel link: missing #fragment");
  if (!/^voidwire:\/\/v1\/?$/i.test(trimmed.slice(0, index))) {
    throw new Error("Invalid tunnel link: expected voidwire://v1#<payload>");
  }
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(trimmed.slice(index + 1))));
  } catch {
    throw new Error("Invalid tunnel link: payload is not base64url JSON");
  }
  return parseTunnelOffer(payload);
}

export function parseTunnelOffer(payload: unknown): TunnelOffer {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Invalid tunnel offer");
  }
  const r = payload as Record<string, unknown>;
  if (r.v !== 1) throw new Error("Unsupported tunnel offer version");
  if (typeof r.tunnel !== "string" || r.tunnel.length === 0) throw new Error("Invalid tunnel name");
  if (typeof r.serverPublicKeyB64 !== "string" || r.serverPublicKeyB64.length === 0) {
    throw new Error("Invalid server public key");
  }
  if (typeof r.serverId !== "string" || !ROUTE_ID_PATTERN.test(r.serverId)) {
    throw new Error("Invalid server route id");
  }
  if (r.code !== undefined && (typeof r.code !== "string" || r.code.length === 0)) {
    throw new Error("Invalid enrollment code");
  }
  if (r.label !== undefined && typeof r.label !== "string") throw new Error("Invalid label");
  const relay = r.relay as Record<string, unknown> | undefined;
  if (!relay || typeof relay.endpoint !== "string" || relay.endpoint.length === 0) {
    throw new Error("Invalid relay endpoint");
  }
  if (typeof relay.useTls !== "boolean") throw new Error("Invalid relay useTls");
  return {
    v: 1,
    relay: { endpoint: relay.endpoint, useTls: relay.useTls },
    serverId: r.serverId,
    serverPublicKeyB64: r.serverPublicKeyB64,
    tunnel: r.tunnel,
    ...(typeof r.code === "string" ? { code: r.code } : {}),
    ...(typeof r.label === "string" ? { label: r.label } : {}),
  };
}

export function encodeTunnelOffer(offer: TunnelOffer): string {
  parseTunnelOffer(offer);
  return bytesToBase64Url(utf8(JSON.stringify(offer)));
}

export function encodeTunnelLink(offer: TunnelOffer): string {
  return `${LINK_PREFIX}${encodeTunnelOffer(offer)}`;
}
