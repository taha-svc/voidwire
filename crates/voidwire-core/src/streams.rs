//! TCP over QUIC data streams (T12). Design: "Data streams" and "Bandwidth
//! caps" in `docs/protocol-v2.md`.

use std::sync::Arc;

use iroh::endpoint::{RecvStream, SendStream};

use crate::control::RESET_TUNNEL_CLOSING;
use crate::server::TunnelCtx;

/// Serves one data stream of a tunnel that is `ready`. T12 implements it;
/// until then it resets the stream with code 3, tunnel closing.
pub async fn serve_stream(_ctx: Arc<TunnelCtx>, mut send: SendStream, mut recv: RecvStream) {
    let _ = send.reset(RESET_TUNNEL_CLOSING);
    let _ = recv.stop(RESET_TUNNEL_CLOSING);
}
