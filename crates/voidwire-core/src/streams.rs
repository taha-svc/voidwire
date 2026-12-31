//! TCP over QUIC data streams (T12). Design: "Data streams" and "Bandwidth
//! caps" in `docs/protocol-v2.md`.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt, WriteError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::bandwidth::TokenBucket;
use crate::control::{
    RESET_BY_PEER, RESET_TARGET_UNREACHABLE, RESET_UNKNOWN_STREAM_KIND, STREAM_KIND_TCP,
};
use crate::server::TunnelCtx;
use crate::target::dial_addrs;

/// Bytes copied per read, and so per bucket take.
// why: small next to a cap, so the debt one take leaves stays short.
const CHUNK: usize = 16 * 1024;

/// Time a data stream has to send its kind byte, and then the target has to
/// accept the server's dial. The server resets the stream after either.
pub const STREAM_START_TIMEOUT: Duration = Duration::from_secs(10);

/// Opens a data stream on `conn` for one TCP connection: a bidirectional
/// stream that starts with [`STREAM_KIND_TCP`].
pub async fn open_tcp_stream(conn: &Connection) -> Result<(SendStream, RecvStream), WriteError> {
    let (mut send, recv) = conn.open_bi().await?;
    send.write_all(&[STREAM_KIND_TCP]).await?;
    Ok((send, recv))
}

/// Serves one data stream of a tunnel that is `ready`: dials the tunnel's
/// target and splices the two, through the tunnel's buckets. Resets it at
/// once when the tunnel is at its cap of target connections.
pub async fn serve_stream(ctx: Arc<TunnelCtx>, mut send: SendStream, mut recv: RecvStream) {
    let Ok(_permit) = ctx.target_connections.try_acquire() else {
        return reset(&mut send, &mut recv, RESET_TARGET_UNREACHABLE);
    };
    let mut kind = [0];
    let read = timeout(ctx.stream_start_timeout, recv.read_exact(&mut kind)).await;
    if !matches!(read, Ok(Ok(()))) || kind != [STREAM_KIND_TCP] {
        return reset(&mut send, &mut recv, RESET_UNKNOWN_STREAM_KIND);
    }
    // why: read per stream, so a target changed in the store applies to the
    // next stream of a live connection.
    let (host, port) = ctx.target();
    let addrs = dial_addrs(&host, port);
    let dial = timeout(ctx.stream_start_timeout, TcpStream::connect(&addrs[..])).await;
    let tcp = match dial.unwrap_or_else(|elapsed| Err(elapsed.into())) {
        Ok(tcp) => tcp,
        Err(e) => {
            tracing::warn!("tunnel {}: dialing the target failed: {e}", ctx.name);
            return reset(&mut send, &mut recv, RESET_TARGET_UNREACHABLE);
        }
    };
    splice(
        tcp,
        send,
        recv,
        Some(ctx.up.clone()),
        Some(ctx.down.clone()),
    )
    .await;
}

/// Resets and stops both halves of a stream with `code`.
fn reset(send: &mut SendStream, recv: &mut RecvStream, code: VarInt) {
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

/// Copies `recv` to `tcp` through `to_tcp` and `tcp` to `send` through
/// `from_tcp` (`None` for no cap) until both directions end. A QUIC finish
/// becomes a TCP shutdown of the write side and a TCP EOF a QUIC finish. Any
/// error on either side resets and stops the stream with [`RESET_BY_PEER`]
/// and aborts the TCP connection with an RST.
pub async fn splice(
    mut tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
    to_tcp: Option<TokenBucket>,
    from_tcp: Option<TokenBucket>,
) {
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let quic_to_tcp = async {
        let mut buf = vec![0; CHUNK];
        while let Some(n) = recv.read(&mut buf).await.map_err(drop)? {
            if let Some(bucket) = &to_tcp {
                bucket.take(n).await;
            }
            tcp_write.write_all(&buf[..n]).await.map_err(drop)?;
        }
        tcp_write.shutdown().await.map_err(drop)
    };
    let tcp_to_quic = async {
        let mut buf = vec![0; CHUNK];
        loop {
            let n = tokio::select! {
                n = tcp_read.read(&mut buf) => n.map_err(drop)?,
                // why: otherwise a stop goes unseen while the TCP side is idle.
                _ = send.stopped() => return Err(()),
            };
            if n == 0 {
                break;
            }
            if let Some(bucket) = &from_tcp {
                bucket.take(n).await;
            }
            send.write_all(&buf[..n]).await.map_err(drop)?;
        }
        send.finish().map_err(drop)
    };
    if tokio::try_join!(quic_to_tcp, tcp_to_quic).is_err() {
        reset(&mut send, &mut recv, RESET_BY_PEER);
        // why: a zero linger makes the drop send an RST instead of a FIN.
        let _ = tcp.set_zero_linger();
    }
}
