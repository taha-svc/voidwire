//! Client loopback listener: one data stream per local TCP connection, over a
//! pairing's connection that comes back when it drops. Design: "Overview" and
//! "Data streams" in `docs/protocol-v2.md`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use n0_future::task::AbortOnDropHandle;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::client::{ClientError, ClientOptions, PairingConnection, connect};
use crate::pairings::Pairing;
use crate::streams::{open_tcp_stream, splice};

/// Why the listener didn't start.
#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// Binding the local address failed.
    #[error("binding {0}: {1}")]
    Bind(SocketAddr, io::Error),
    /// The first connection to the server failed.
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// A running listener. Dropping it stops accepting; [`Listener::stop`] also
/// closes the connection to the server.
pub struct Listener {
    local_addr: SocketAddr,
    shared: Arc<Shared>,
    accept: AbortOnDropHandle<()>,
}

/// The pairing and its current connection.
struct Shared {
    pairing: Pairing,
    options: ClientOptions,
    /// `None` after a reconnect failed.
    // why: an async mutex, so one local connection reconnects at a time and
    // the others wait for its result.
    ready: Mutex<Option<PairingConnection>>,
}

/// Binds `local`, connects with `pairing`, then carries each TCP connection
/// accepted on `local` over its own data stream. A closed connection to the
/// server is replaced on the next local connection; `local` stays bound.
pub async fn listen(
    pairing: Pairing,
    local: SocketAddr,
    options: ClientOptions,
) -> Result<Listener, ListenError> {
    let bind_error = |e| ListenError::Bind(local, e);
    let tcp = TcpListener::bind(local).await.map_err(bind_error)?;
    let local_addr = tcp.local_addr().map_err(bind_error)?;
    let ready = connect(&pairing, &options).await?;
    let shared = Arc::new(Shared {
        pairing,
        options,
        ready: Mutex::new(Some(ready)),
    });
    let accept = AbortOnDropHandle::new(tokio::spawn(accept_loop(tcp, shared.clone())));
    Ok(Listener {
        local_addr,
        shared,
        accept,
    })
}

impl Listener {
    /// The bound local address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Unbinds, drops every local connection and closes the connection to
    /// the server.
    pub async fn stop(self) {
        self.accept.abort();
        let _ = self.accept.await;
        if let Some(ready) = self.shared.ready.lock().await.take() {
            ready.endpoint.close().await;
        }
    }
}

/// Forwards each accepted TCP connection in its own task.
async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    // why: aborting this task drops the set, which aborts every forward.
    let mut forwards = JoinSet::new();
    loop {
        match listener.accept().await {
            Ok((tcp, _)) => {
                forwards.spawn(forward(shared.clone(), tcp));
            }
            Err(e) => {
                let tunnel = &shared.pairing.tunnel;
                tracing::warn!("tunnel {tunnel}: accepting a local connection failed: {e}");
                // why: errors like EMFILE repeat at once; the pause stops a spin.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        while forwards.try_join_next().is_some() {}
    }
}

/// Carries `tcp` over a new data stream.
async fn forward(shared: Arc<Shared>, tcp: TcpStream) {
    let tunnel = &shared.pairing.tunnel;
    let conn = match shared.conn().await {
        Ok(conn) => conn,
        Err(e) => {
            return tracing::warn!("tunnel {tunnel}: dropping a local connection: {e}");
        }
    };
    match open_tcp_stream(&conn).await {
        Ok((send, recv)) => splice(tcp, send, recv, None, None).await,
        Err(e) => tracing::warn!("tunnel {tunnel}: opening a data stream failed: {e}"),
    }
}

impl Shared {
    /// The connection to the server, connecting again if the last one closed.
    async fn conn(&self) -> Result<Connection, ClientError> {
        let mut ready = self.ready.lock().await;
        if let Some(current) = ready.as_ref()
            && current.conn.close_reason().is_none()
        {
            return Ok(current.conn.clone());
        }
        // why: closed before the new endpoint binds, so two endpoints never
        // hold the pairing key on the relay at once.
        if let Some(lost) = ready.take() {
            lost.endpoint.close().await;
        }
        let new = connect(&self.pairing, &self.options).await?;
        let conn = new.conn.clone();
        *ready = Some(new);
        Ok(conn)
    }
}
