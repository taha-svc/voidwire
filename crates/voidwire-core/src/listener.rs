//! Client loopback listener: one data stream per local TCP connection, over a
//! pairing's connection that comes back when it drops. Design: "Overview" and
//! "Data streams" in `docs/protocol-v2.md`.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError};
use n0_future::task::AbortOnDropHandle;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

use crate::client::{ClientError, ClientOptions, PairingConnection, connect};
use crate::control::CLOSE_MOVED;
use crate::pairings::{self, Pairing, PairingsError};
use crate::streams::{open_tcp_stream, splice};

/// Delays before each proactive reconnect after `CLOSE_MOVED`.
// why: spread over ~5 s so clients do not reconnect in lockstep while still
// migrating well before the grace window ends.
const MOVED_RETRY_DELAYS_MS: &[u64] = &[150, 300, 500, 1000, 1500, 1500];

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
    _stop_guard: StopGuard,
}

/// Notifies any active `watch_moved` task when the listener is dropped.
struct StopGuard {
    stopped: Arc<AtomicBool>,
    stop: Arc<Notify>,
}

impl Drop for StopGuard {
    fn drop(&mut self) {
        // why: wake any `watch_moved` task even if the caller dropped the
        // listener without calling `stop`.
        self.stopped.store(true, Ordering::Release);
        self.stop.notify_waiters();
    }
}

/// Mutable listener connection state guarded by an async mutex.
struct ListenerState {
    pairing: Pairing,
    /// `None` after a reconnect failed.
    ready: Option<PairingConnection>,
}

/// The pairing and its current connection.
struct Shared {
    home: Option<PathBuf>,
    options: ClientOptions,
    /// Tunnel name; unchanged across server key migrations.
    tunnel: String,
    /// Latest server endpoint id, updated after a `moved` migration.
    current_server: std::sync::Mutex<EndpointId>,
    /// Set when the listener stops or is dropped, to end `watch_moved` cleanly.
    stopped: Arc<AtomicBool>,
    stop: Arc<Notify>,
    // why: an async mutex, so one local connection reconnects at a time and
    // the others wait for its result.
    state: Mutex<ListenerState>,
}

/// Binds `local`, connects with `pairing`, then carries each TCP connection
/// accepted on `local` over its own data stream. A closed connection to the
/// server is replaced on the next local connection (or proactively after
/// `CLOSE_MOVED`); `local` stays bound.
pub async fn listen(
    pairing: Pairing,
    local: SocketAddr,
    options: ClientOptions,
) -> Result<Listener, ListenError> {
    listen_in(None, pairing, local, options).await
}

/// Like [`listen`], and when `home` is `Some`, persists server key migrations
/// and relay updates into `home`'s `pairings.json`.
pub async fn listen_in(
    home: Option<PathBuf>,
    pairing: Pairing,
    local: SocketAddr,
    options: ClientOptions,
) -> Result<Listener, ListenError> {
    let bind_error = |e| ListenError::Bind(local, e);
    let tcp = TcpListener::bind(local).await.map_err(bind_error)?;
    let local_addr = tcp.local_addr().map_err(bind_error)?;
    let ready = connect(&pairing, &options).await?;
    if let Some(home) = home.as_deref()
        && let Err(e) = persist_if_changed(home, &pairing, &ready.pairing)
    {
        ready.endpoint.close().await;
        return Err(ListenError::Client(e.into()));
    }
    let initial_conn = ready.conn.clone();
    let initial_server = ready.pairing.server;
    let initial_pairing = ready.pairing.clone();
    let tunnel = initial_pairing.tunnel.clone();
    let shared = Arc::new(Shared {
        home,
        options,
        tunnel,
        current_server: std::sync::Mutex::new(initial_server),
        stopped: Arc::new(AtomicBool::new(false)),
        stop: Arc::new(Notify::new()),
        state: Mutex::new(ListenerState {
            pairing: initial_pairing,
            ready: Some(ready),
        }),
    });
    spawn_watch_moved(&shared, initial_conn);
    let accept = AbortOnDropHandle::new(tokio::spawn(accept_loop(tcp, shared.clone())));
    let _stop_guard = StopGuard {
        stopped: shared.stopped.clone(),
        stop: shared.stop.clone(),
    };
    Ok(Listener {
        local_addr,
        shared,
        accept,
        _stop_guard,
    })
}

impl Listener {
    /// The bound local address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The endpoint id of the server the listener currently targets.
    pub fn server_id(&self) -> EndpointId {
        *self.shared.current_server.lock().unwrap()
    }

    /// Unbinds, drops every local connection and closes the connection to
    /// the server.
    pub async fn stop(self) {
        self.shared.stopped.store(true, Ordering::Release);
        self.shared.stop.notify_waiters();
        self.accept.abort();
        let _ = self.accept.await;
        if let Some(ready) = self.shared.state.lock().await.ready.take() {
            ready.endpoint.close().await;
        }
    }
}

/// Persists `updated` in `home` when its server or relays differ from `old`.
fn persist_if_changed(home: &Path, old: &Pairing, updated: &Pairing) -> Result<(), PairingsError> {
    if updated.server != old.server {
        pairings::migrate(home, &old.server, updated)
    } else if updated.relays != old.relays {
        pairings::save(home, updated)
    } else {
        Ok(())
    }
}

/// Watches `conn` for `CLOSE_MOVED` and proactively reconnects before the
/// server's grace window expires.
fn spawn_watch_moved(shared: &Arc<Shared>, conn: Connection) {
    let weak = Arc::downgrade(shared);
    let stopped = shared.stopped.clone();
    let stop = shared.stop.clone();
    let tunnel = shared.tunnel.clone();
    tokio::spawn(async move {
        let reason = tokio::select! {
            _ = stop.notified() => return,
            reason = conn.closed() => reason,
        };
        if stopped.load(Ordering::Acquire) {
            return;
        }
        let is_moved = matches!(
            reason,
            ConnectionError::ApplicationClosed(close) if close.error_code == CLOSE_MOVED
        );
        if !is_moved {
            return;
        }
        for &ms in MOVED_RETRY_DELAYS_MS {
            if stopped.load(Ordering::Acquire) {
                return;
            }
            tokio::select! {
                _ = stop.notified() => return,
                () = tokio::time::sleep(Duration::from_millis(ms)) => {}
            }
            if stopped.load(Ordering::Acquire) {
                return;
            }
            let Some(shared) = weak.upgrade() else {
                return;
            };
            match shared.conn().await {
                // why: `Shared::conn` arms a fresh watcher on the new connection.
                Ok(_) => return,
                Err(e) => {
                    tracing::debug!("tunnel {tunnel}: proactive reconnect after moved failed: {e}");
                }
            }
        }
    });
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
                let tunnel = &shared.tunnel;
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
    let tunnel = &shared.tunnel;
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
    async fn conn(self: &Arc<Self>) -> Result<Connection, ClientError> {
        let mut state = self.state.lock().await;
        if let Some(current) = state.ready.as_ref()
            && current.conn.close_reason().is_none()
        {
            return Ok(current.conn.clone());
        }
        // why: closed before the new endpoint binds, so two endpoints never
        // hold the pairing key on the relay at once.
        if let Some(lost) = state.ready.take() {
            lost.endpoint.close().await;
        }
        let new = connect(&state.pairing, &self.options).await?;
        if new.pairing.server != state.pairing.server || new.pairing.relays != state.pairing.relays
        {
            if let Some(home) = self.home.as_deref()
                && let Err(e) = persist_if_changed(home, &state.pairing, &new.pairing)
            {
                // why: keep the migrated pairing in memory so live traffic
                // continues even if persisting to disk fails.
                tracing::warn!(
                    "tunnel {}: saving migrated pairing failed: {e}",
                    state.pairing.tunnel
                );
            }
            state.pairing = new.pairing.clone();
            *self.current_server.lock().unwrap() = new.pairing.server;
        }
        let conn = new.conn.clone();
        state.ready = Some(new);
        drop(state);
        spawn_watch_moved(self, conn.clone());
        Ok(conn)
    }
}
