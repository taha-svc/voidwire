//! When `--bind primary` rebuilds the server endpoint. Design: "Which local
//! addresses become candidates" in `docs/protocol-v2.md`.

use std::net::Ipv4Addr;
use std::time::Duration;

use netwatch::interfaces::{IpNet, State};

/// How often the server reads the interface state.
// why: polling is the smallest watcher, and 2 s leaves room for the rebuild
// inside the 10 s the direct path has to come back in.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// What `--bind primary` binds IPv4 to: the default-route interface's name,
/// its first IPv4 address and that address's prefix length.
pub type Primary = (String, Ipv4Addr, u8);

/// The [`Primary`] of `state`, or `None` without a default route or an IPv4
/// address on it.
pub fn primary(state: &State) -> Option<Primary> {
    let name = state.default_route_interface.as_ref()?;
    let v4 = state
        .interfaces
        .get(name)?
        .addrs()
        .find_map(|net| match net {
            IpNet::V4(net) => Some(net),
            IpNet::V6 { .. } => None,
        })?;
    Some((name.clone(), v4.addr(), v4.prefix_len()))
}

/// Whether an endpoint bound for `bound` must be rebuilt now that the primary
/// is `now`.
// why: with no primary there is nothing to bind, so the old endpoint stays
// until one comes back.
pub fn needs_rebuild(bound: Option<&Primary>, now: Option<&Primary>) -> bool {
    now.is_some() && now != bound
}
