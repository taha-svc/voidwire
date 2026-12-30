# Security model

- The relay sees route ids, IPs, timing and ciphertext sizes, never plaintext.
  Use TLS to the relay (`wss://`, the default for a `host:port` address) to
  protect metadata on that hop.
- Noise NK authenticates the **server**; the Ed25519 challenge authenticates
  the **client**. Neither side accepts legacy (unprotected) mode.
- Live TCP sessions do not survive a relay drop; the local listener stays bound
  and the next local connection performs a fresh handshake.
- The local listener is a trust boundary: anything on the client machine that
  can reach `127.0.0.1:<port>` can use the tunnel while it is open.
- The tunnel is raw TCP. Keep the target's own authentication and TLS.
- Bandwidth caps are set per tunnel on the server and
  apply when a tunnel session is established (new relay connections); an
  existing live session keeps the cap it started with.
- Backpressure uses `bufferedAmount` polling (5 ms) while congested, since
  browser WebSocket has no drain event. Pauses are per channel.
- Multi-channel placement is per TCP connection (least-loaded channel); a
  single stream is never split across channels.
- SQLite state is a single small database rewritten as a snapshot under a lock
  file. That suits device lists and codes but not a high write rate.
- Service files are generated per user (`systemctl --user` / `launchctl`);
  activation commands are printed, never run automatically.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).
