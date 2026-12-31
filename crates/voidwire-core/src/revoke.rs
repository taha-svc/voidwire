//! Device revocation for live connections. Design: "Enrollment, devices and
//! revocation" in `docs/protocol-v2.md`.

use std::time::Duration;

use iroh::PublicKey;

use crate::admission::{Admission, Admitted};

/// How often a ready connection checks that its device is still pinned.
// why: admission reloads within 500 ms of a revoke, so a revoked device is
// seen within about 1 s, inside the design's 2 s.
const REVOKE_CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// Returns once `device` is no longer pinned to `tunnel` in `admission`.
pub async fn revoked(admission: &Admission, device: &PublicKey, tunnel: &str) {
    let mut check = tokio::time::interval(REVOKE_CHECK_INTERVAL);
    loop {
        check.tick().await;
        match admission.admitted(device) {
            Some(Admitted::Device { tunnel: pinned }) if pinned == tunnel => {}
            _ => return,
        }
    }
}
