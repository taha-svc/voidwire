/** Portable relay WebSocket URL builder (relay protocol v2), mirrors Paseo's builder. */
export function buildRelayUrl(input: {
  endpoint: string;
  useTls: boolean;
  serverId: string;
  role: "server" | "client";
  connectionId?: string;
}): string {
  const trimmed = input.endpoint.trim();
  const v6 = trimmed.match(/^\[([^\]]+)\]:(\d{1,5})$/);
  const v4 = trimmed.match(/^(.+):(\d{1,5})$/);
  if (!v6 && !v4) throw new Error("Relay endpoint must be host:port");
  const host = (v6 ? v6[1] : v4![1])!;
  const port = Number(v6 ? v6[2] : v4![2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid relay port");
  const protocol = input.useTls ? "wss" : "ws";
  const hostPart = v6 || host.includes(":") ? `[${host}]` : host;
  const url = new URL(`${protocol}://${hostPart}:${port}/ws`);
  url.searchParams.set("serverId", input.serverId);
  url.searchParams.set("role", input.role);
  url.searchParams.set("v", "2");
  if (input.connectionId) url.searchParams.set("connectionId", input.connectionId);
  return url.toString();
}
