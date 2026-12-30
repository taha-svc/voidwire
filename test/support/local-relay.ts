/**
 * Minimal local relay that mirrors the v2 semantics of Paseo's
 * packages/relay/src/cloudflare-adapter.ts (control/data/client sockets,
 * sync/connected/disconnected, frame buffering, preimage route auth).
 * Lets the full stack run in unit tests without the public relay.
 */
import { WebSocketServer, type WebSocket } from "ws";
import { parseAndVerifyRelayPreimageAuth } from "@getpaseo/relay/route-auth";

export interface LocalRelay {
  port: number;
  endpoint: string;
  /** Number of open role=server data sockets for a serverId. */
  serverDataSockets(serverId: string): number;
  controlSockets(serverId: string): number;
  /** Total role=server control upgrades accepted (counts reconnects/replacements). */
  controlConnects(): number;
  close(): Promise<void>;
}

interface Session {
  control: Set<WebSocket>;
  serverData: Map<string, WebSocket>;
  clients: Map<string, Set<WebSocket>>;
  pending: Map<string, Array<{ data: Buffer; isBinary: boolean }>>;
}

export async function startLocalRelay(opts: { serverToClientDelayMs?: number } = {}): Promise<LocalRelay> {
  const delay = opts.serverToClientDelayMs ?? 0;
  const sessions = new Map<string, Session>();
  let controlConnectCount = 0;
  const session = (id: string): Session => {
    let s = sessions.get(id);
    if (!s) {
      s = { control: new Set(), serverData: new Map(), clients: new Map(), pending: new Map() };
      sessions.set(id, s);
    }
    return s;
  };
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1", path: "/ws" });
  // Preimage auth for role=server, like the Worker entrypoint.
  wss.shouldHandle = (req) => {
    const url = new URL(req.url ?? "/", "http://x");
    if (url.pathname !== "/ws") return false;
    if (url.searchParams.get("role") === "server") {
      const auth = parseAndVerifyRelayPreimageAuth(
        url.searchParams.get("serverId") ?? "",
        req.headers.authorization,
      );
      return auth.ok;
    }
    return true;
  };

  wss.on("connection", (ws, req) => {
    const url = new URL(req.url ?? "/", "http://x");
    const role = url.searchParams.get("role");
    const serverId = url.searchParams.get("serverId") ?? "";
    let connectionId = (url.searchParams.get("connectionId") ?? "").trim();
    const s = session(serverId);
    const notifyControls = (msg: unknown) => {
      for (const c of s.control) c.send(JSON.stringify(msg));
    };

    if (role === "client") {
      if (!connectionId) connectionId = `conn_${Math.random().toString(16).slice(2, 18)}`;
      let set = s.clients.get(connectionId);
      if (!set) s.clients.set(connectionId, (set = new Set()));
      set.add(ws);
      notifyControls({ type: "connected", connectionId });
      ws.on("message", (data: Buffer, isBinary: boolean) => {
        const server = s.serverData.get(connectionId);
        const pending = s.pending.get(connectionId);
        if (!server || (pending && pending.length > 0)) {
          const list = pending ?? [];
          list.push({ data, isBinary });
          s.pending.set(connectionId, list);
          return;
        }
        server.send(data, { binary: isBinary });
      });
      ws.on("close", () => {
        set!.delete(ws);
        if (set!.size > 0) return;
        s.clients.delete(connectionId);
        s.pending.delete(connectionId);
        s.serverData.get(connectionId)?.close(1001, "Client disconnected");
        notifyControls({ type: "disconnected", connectionId });
      });
      return;
    }

    if (!connectionId) {
      controlConnectCount += 1;
      for (const old of s.control) old.close(1008, "Replaced by new connection");
      s.control.clear();
      s.control.add(ws);
      ws.send(JSON.stringify({ type: "sync", connectionIds: Array.from(s.clients.keys()) }));
      ws.on("close", () => s.control.delete(ws));
      return;
    }

    s.serverData.get(connectionId)?.close(1008, "Replaced by new connection");
    s.serverData.set(connectionId, ws);
    const pending = s.pending.get(connectionId) ?? [];
    s.pending.delete(connectionId);
    for (const frame of pending) ws.send(frame.data, { binary: frame.isBinary });
    ws.on("message", (data: Buffer, isBinary: boolean) => {
      const deliver = () => { for (const c of s.clients.get(connectionId) ?? []) c.send(data, { binary: isBinary }); };
      if (delay > 0) setTimeout(deliver, delay); else deliver();
    });
    ws.on("close", () => {
      if (s.serverData.get(connectionId) === ws) s.serverData.delete(connectionId);
      for (const c of s.clients.get(connectionId) ?? []) c.close(1012, "Server disconnected");
    });
  });

  await new Promise<void>((resolve) => wss.once("listening", () => resolve()));
  const port = (wss.address() as { port: number }).port;
  return {
    port,
    endpoint: `127.0.0.1:${port}`,
    serverDataSockets: (id) => sessions.get(id)?.serverData.size ?? 0,
    controlSockets: (id) => sessions.get(id)?.control.size ?? 0,
    controlConnects: () => controlConnectCount,
    close: () =>
      new Promise<void>((resolve) => {
        for (const c of wss.clients) c.terminate();
        wss.close(() => resolve());
      }),
  };
}
