//! voidwire protocol v2: TCP tunnels over iroh QUIC, direct when NATs allow,
//! through a relay the user chooses. Design: `docs/protocol-v2.md`.
//!
//! Every module is declared here up front so phase-01 tasks touch only their
//! own file.

/// Admission in iroh's `after_handshake` hook (T8).
pub mod admission;
/// Token buckets for per-tunnel bandwidth caps (T11).
pub mod bandwidth;
/// Client: pairings, enrollment and reconnects (T14).
pub mod client;
/// Control stream framing and messages (T9).
pub mod control;
/// Endpoint construction with the v2 transport settings (T7).
pub mod endpoint;
/// Enrollment keys derived from link codes, and enroll signatures (T3).
pub mod enroll;
/// Server home: key file and lock (T6).
pub mod home;
/// Pairing links: `voidwire://v2#...` (T2).
pub mod link;
/// Client loopback listener (T15).
pub mod listener;
/// Endpoint rebuilds on network changes for `--bind primary` (T16).
pub mod netchange;
/// Client pairing store (T14).
pub mod pairings;
/// Device revocation for live connections (T13).
pub mod revoke;
/// Server accept loop and control stream (T10).
pub mod server;
/// Server SQLite store (T4).
pub mod store;
/// TCP over QUIC data streams (T12).
pub mod streams;
/// Target address policy (T5).
pub mod target;
