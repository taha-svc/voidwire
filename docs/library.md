# Using voidwire as a library

```ts
// Node
import { listen, loadOrCreateDevice } from "voidwire/client/node";
import { parseTunnelLink } from "voidwire";
import { WebSocket } from "ws";

const listener = await listen(parseTunnelLink(link), {
  device: loadOrCreateDevice(),
  localPort: 8080,
  channels: 2,                         // optional: 2 relay channels for parallel streams
  sendHighWaterBytes: 4 * 1024 * 1024, // optional backpressure threshold
  createSocket: (url) => new WebSocket(url) as any,
});

// Portable (browser or Node): one authenticated binary tunnel, bring your own mux
import { openTunnelWire } from "voidwire/client";
const wire = await openTunnelWire(offer, { device, createSocket });
await wire.sendBinary(frameBytes);
wire.onBinary((bytes) => { /* ... */ });
```

`openTunnelWire` and `parseTunnelLink` use only WebCrypto/global APIs and the
`@noble` packages, so they run in a browser given a WebSocket factory. Only
`listen`, `TunnelMuxClient` and the CLIs need Node's `net`.
