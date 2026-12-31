//! Server accept loop and control stream. Design: "Connection setup" and
//! "Enrollment, devices and revocation" in `docs/protocol-v2.md`.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointId, PublicKey, RelayMap};
use n0_future::task::AbortOnDropHandle;
use netwatch::interfaces::State;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};

use crate::admission::{Admission, Admitted};
use crate::bandwidth::TokenBucket;
use crate::control::{
    CLOSE_AUTH_FAILED, CLOSE_DONE, CLOSE_PROTOCOL_ERROR, CLOSE_REVOKED, CLOSE_SHUTTING_DOWN,
    ControlMessage, ERROR_AUTH_FAILED, HELLO_TIMEOUT, MAX_PENDING, PROTOCOL_VERSION,
    RESET_TUNNEL_CLOSING, read_frame, write_frame,
};
use crate::endpoint::{self, ALPN, BindMode, EndpointOptions, PrimaryBindError};
use crate::enroll::{enrollment_key, new_code, verify_enroll};
use crate::home::{HomeError, load_or_create_server_key};
use crate::link::{Link, RelayEntry};
use crate::netchange::{POLL_INTERVAL, Primary, needs_rebuild, primary};
use crate::revoke::revoked;
use crate::store::{Store, StoreError, Tunnel};
use crate::streams::{STREAM_START_TIMEOUT, serve_stream};

/// Most data streams open at once, as `ready` announces it.
// why: must match max_concurrent_bidi_streams in endpoint.rs's transport config.
const MAX_STREAMS: u32 = 1024;

/// Most target connections, and so data streams, one tunnel has open at once
/// across all its connections; the server resets streams past it.
pub const MAX_TARGET_CONNECTIONS: usize = 256;

/// Most ready connections one client key keeps; the server closes its oldest
/// past it.
// why: a client needs one per pairing; the rest covers reconnects while the
// server still holds connections the client already lost.
const MAX_CONNECTIONS_PER_KEY: usize = 4;

/// Close reason when the first message is missing, late or malformed.
const NO_HELLO: &[u8] = b"expected hello or enroll";

/// How often the server checks the store for caps and targets changed by
/// other handles.
// why: as admission's watcher, so a changed cap applies within the design's 2 s.
const CAPS_INTERVAL: Duration = Duration::from_millis(500);

/// The server's store in `home`. why: 0.1 used `voidwire.sqlite` in the same
/// home, so v2 keeps its own file.
pub fn store_path(home: &Path) -> PathBuf {
    home.join("store.sqlite")
}

/// How to run a server.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    /// Server home: `server.key` and the store.
    pub home: PathBuf,
    /// Relays the endpoint uses.
    pub relays: RelayMap,
    /// `--relay-only`.
    pub relay_only: bool,
    /// `--bind`.
    pub bind: BindMode,
    /// `--portmap`.
    pub portmap: bool,
    /// Roots for the relay's TLS certificate; `None` keeps iroh's default.
    pub ca_tls_config: Option<CaTlsConfig>,
    /// Time a connection has to send its first message.
    pub hello_timeout: Duration,
    /// Most connections kept before their first message.
    pub max_pending: usize,
    /// Time a data stream has to send its kind byte, and then the target has
    /// to accept the dial.
    pub stream_start_timeout: Duration,
    /// Most target connections one tunnel has open at once.
    pub max_target_connections: usize,
}

impl ServerOptions {
    /// The design's defaults: `--bind primary`, no relay-only, no port mapping,
    /// [`HELLO_TIMEOUT`], [`MAX_PENDING`], [`STREAM_START_TIMEOUT`] and
    /// [`MAX_TARGET_CONNECTIONS`].
    pub fn new(home: PathBuf, relays: RelayMap) -> Self {
        Self {
            home,
            relays,
            relay_only: false,
            bind: BindMode::Primary,
            portmap: false,
            ca_tls_config: None,
            hello_timeout: HELLO_TIMEOUT,
            max_pending: MAX_PENDING,
            stream_start_timeout: STREAM_START_TIMEOUT,
            max_target_connections: MAX_TARGET_CONNECTIONS,
        }
    }
}

/// Why a server didn't start.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Reading or creating `server.key` failed.
    #[error(transparent)]
    Home(#[from] HomeError),
    /// Opening the store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// `--bind primary` found no address.
    #[error(transparent)]
    PrimaryBind(#[from] PrimaryBindError),
    /// Binding the endpoint failed.
    #[error("binding the server endpoint: {0}")]
    Bind(#[from] iroh::endpoint::BindError),
}

/// What the data streams of a ready tunnel need, one per tunnel, shared by
/// all its connections and kept as in the store.
pub struct TunnelCtx {
    /// Tunnel name.
    pub name: String,
    /// Target host and port the server dials.
    target: Mutex<(String, u16)>,
    /// The tunnel's bucket for client to target bytes.
    pub up: TokenBucket,
    /// The tunnel's bucket for target to client bytes.
    pub down: TokenBucket,
    /// [`ServerOptions::stream_start_timeout`].
    pub stream_start_timeout: Duration,
    /// A permit per data stream served, [`ServerOptions::max_target_connections`]
    /// in all.
    pub target_connections: Semaphore,
}

impl TunnelCtx {
    /// The target host and port the server dials now.
    pub fn target(&self) -> (String, u16) {
        self.target.lock().unwrap().clone()
    }

    /// Sets the target and both buckets' cap to `tunnel`'s.
    fn update(&self, tunnel: &Tunnel) {
        *self.target.lock().unwrap() = (tunnel.target_host.clone(), tunnel.target_port);
        self.up.set_rate(tunnel.bandwidth);
        self.down.set_rate(tunnel.bandwidth);
    }
}

/// A running server.
pub struct Server {
    shared: Arc<Shared>,
    /// The `--bind primary` watcher, aborted with the server.
    watch: Option<AbortOnDropHandle<()>>,
    /// The caps watcher, aborted with the server.
    caps: AbortOnDropHandle<()>,
}

struct Shared {
    id: EndpointId,
    /// The current endpoint; a rebuild replaces it.
    endpoint: Mutex<Endpoint>,
    /// What the endpoint is built from. why: held through a rebuild and by
    /// shutdown, so the two never overlap.
    rebuild: tokio::sync::Mutex<EndpointOptions>,
    hello_timeout: Duration,
    max_pending: usize,
    stream_start_timeout: Duration,
    max_target_connections: usize,
    /// Connections that haven't sent their first message, oldest first.
    pending: Mutex<VecDeque<Connection>>,
    /// Connections past `ready`, by client key, oldest first.
    ready: Mutex<HashMap<PublicKey, VecDeque<Connection>>>,
    /// Every connection past the handshake, by client key and connection id.
    /// why: shutdown closes them all.
    live: Mutex<HashMap<(PublicKey, usize), Connection>>,
    admission: Admission,
    store: Mutex<Store>,
    /// Every tunnel served so far, by name.
    tunnels: Mutex<HashMap<String, Arc<TunnelCtx>>>,
}

impl Server {
    /// Binds the endpoint for the home in `options` and spawns the accept loop.
    pub async fn spawn(options: ServerOptions) -> Result<Self, ServerError> {
        let secret_key = load_or_create_server_key(&options.home)?;
        let path = store_path(&options.home);
        let store = Store::open(&path)?;
        // why: read before any connection makes a tunnel context, so no change
        // goes unseen.
        let caps_version = store.data_version()?;
        let admission = Admission::open(&path)?;
        let endpoint_options = EndpointOptions {
            relays: options.relays,
            secret_key,
            alpns: vec![ALPN.to_vec()],
            relay_only: options.relay_only,
            bind: options.bind,
            portmap: options.portmap,
            ca_tls_config: options.ca_tls_config,
        };
        // why: read before binding, so a change while binding still counts as one.
        let bound = if options.bind == BindMode::Primary && !options.relay_only {
            Some(primary(&State::new().await))
        } else {
            None
        };
        let endpoint = bind(endpoint_options.clone(), &admission).await?;
        let shared = Arc::new(Shared {
            id: endpoint.id(),
            endpoint: Mutex::new(endpoint.clone()),
            rebuild: tokio::sync::Mutex::new(endpoint_options),
            hello_timeout: options.hello_timeout,
            max_pending: options.max_pending,
            stream_start_timeout: options.stream_start_timeout,
            max_target_connections: options.max_target_connections,
            pending: Mutex::default(),
            ready: Mutex::default(),
            live: Mutex::default(),
            admission,
            store: Mutex::new(store),
            tunnels: Mutex::default(),
        });
        tokio::spawn(accept_loop(endpoint, shared.clone()));
        let watch = bound.map(|bound| {
            AbortOnDropHandle::new(tokio::spawn(watch_primary(shared.clone(), bound)))
        });
        let caps = tokio::spawn(watch_caps(shared.clone(), caps_version));
        let caps = AbortOnDropHandle::new(caps);
        Ok(Self {
            shared,
            watch,
            caps,
        })
    }

    /// The server's current endpoint, for its id and addresses. A rebuild
    /// replaces it; the id stays.
    pub fn endpoint(&self) -> Endpoint {
        self.shared.endpoint.lock().unwrap().clone()
    }

    /// Rebuilds the endpoint as a `--bind primary` network change does: binds
    /// a new one with the same key, relays and hooks, then closes the old one,
    /// dropping its connections. Clients reconnect.
    pub async fn rebuild_endpoint(&self) -> Result<(), ServerError> {
        rebuild(&self.shared).await
    }

    /// Closes every connection with code 4, shutting down, then the endpoint.
    pub async fn shutdown(self) {
        let _rebuild = self.shared.rebuild.lock().await;
        drop(self.watch);
        drop(self.caps);
        for conn in self.shared.live.lock().unwrap().values() {
            conn.close(CLOSE_SHUTTING_DOWN, b"shutting down");
        }
        let endpoint = self.shared.endpoint.lock().unwrap().clone();
        endpoint.close().await;
    }
}

/// Binds a server endpoint from `options` with the admission hook.
async fn bind(options: EndpointOptions, admission: &Admission) -> Result<Endpoint, ServerError> {
    let builder = endpoint::builder(options).await?;
    Ok(builder.hooks(admission.clone()).bind().await?)
}

/// Swaps in a freshly bound endpoint and accepts on it, then closes the old one.
// why: binding first keeps the old endpoint serving if the bind fails.
async fn rebuild(shared: &Arc<Shared>) -> Result<(), ServerError> {
    let options = shared.rebuild.lock().await;
    let endpoint = bind(options.clone(), &shared.admission).await?;
    let old = std::mem::replace(&mut *shared.endpoint.lock().unwrap(), endpoint.clone());
    tokio::spawn(accept_loop(endpoint, shared.clone()));
    old.close().await;
    Ok(())
}

/// Polls the interface state and rebuilds the endpoint when the primary
/// differs from `bound`, the one it was bound for.
async fn watch_primary(shared: Arc<Shared>, mut bound: Option<Primary>) {
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let now = primary(&State::new().await);
        if !needs_rebuild(bound.as_ref(), now.as_ref()) {
            continue;
        }
        tracing::info!("server: default route now {now:?}, rebuilding the endpoint");
        match rebuild(&shared).await {
            Ok(()) => bound = now,
            // why: `bound` stays, so the next poll tries again.
            Err(e) => tracing::warn!("server: rebuilding the endpoint failed: {e}"),
        }
    }
}

/// Applies the store's caps and targets to the tunnels' contexts each time
/// another handle commits after data version `seen`.
// why: the server's own handle suffices, since its own writes, which leave
// the data version unchanged, are enrollments and never change a tunnel. The
// store calls are short WAL reads, as in admission's watcher.
async fn watch_caps(shared: Arc<Shared>, mut seen: i64) {
    loop {
        tokio::time::sleep(CAPS_INTERVAL).await;
        if let Err(e) = shared.reload_caps_if_changed(&mut seen) {
            tracing::warn!("server: reloading caps failed: {e}");
        }
    }
}

/// Spawns a task per connection the admission hook lets in.
async fn accept_loop(endpoint: Endpoint, shared: Arc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            // why: an error here is a key the admission hook rejected.
            let Ok(conn) = incoming.await else { return };
            let id = (conn.remote_id(), conn.stable_id());
            shared.live.lock().unwrap().insert(id, conn.clone());
            serve_connection(&shared, &conn).await;
            shared.live.lock().unwrap().remove(&id);
        });
    }
}

/// Runs one connection: its first message, then its data streams until it closes.
async fn serve_connection(shared: &Shared, conn: &Connection) {
    shared.pend(conn);
    let deadline = Instant::now() + shared.hello_timeout;
    let Ok(Ok((mut send, mut recv))) = timeout_at(deadline, conn.accept_bi()).await else {
        shared.unpend(conn);
        return conn.close(CLOSE_PROTOCOL_ERROR, NO_HELLO);
    };
    // why: the client opens data streams only after `ready`; any that come
    // sooner are reset.
    let ctx = tokio::select! {
        ctx = answer_first(shared, conn, deadline, &mut send, &mut recv) => ctx,
        () = reset_streams(conn) => return,
    };
    let Some(ctx) = ctx else { return };
    shared.add_ready(conn);
    let streams = async {
        while let Ok((send, recv)) = conn.accept_bi().await {
            tokio::spawn(serve_stream(ctx.clone(), send, recv));
        }
    };
    // why: only a ready connection watches its pin; an enrollment connection
    // loses its key when it enrolls and closes itself with code 0.
    let device = conn.remote_id();
    tokio::select! {
        () = streams => {}
        () = revoked(&shared.admission, &device, &ctx.name) => {
            conn.close(CLOSE_REVOKED, b"revoked");
        }
    }
    shared.remove_ready(conn);
}

/// Resets every stream the client opens until the connection closes.
async fn reset_streams(conn: &Connection) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let _ = send.reset(RESET_TUNNEL_CLOSING);
        let _ = recv.stop(RESET_TUNNEL_CLOSING);
    }
}

/// Reads and answers the first control message, due by `deadline`. Returns
/// the tunnel once `ready` is sent, or `None` once the connection is closing.
async fn answer_first(
    shared: &Shared,
    conn: &Connection,
    deadline: Instant,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Option<Arc<TunnelCtx>> {
    let first = timeout_at(deadline, read_frame(recv)).await;
    shared.unpend(conn);
    let Ok(Ok(msg)) = first else {
        conn.close(CLOSE_PROTOCOL_ERROR, NO_HELLO);
        return None;
    };
    let remote = conn.remote_id();
    let enrolled = match (shared.admission.admitted(&remote), msg) {
        (Some(Admitted::Device { tunnel }), ControlMessage::Hello { v, tunnel: named })
            if v == PROTOCOL_VERSION && named == tunnel =>
        {
            // why: the tunnel may have been removed since admission loaded the pin.
            if let Some((ctx, bandwidth)) = shared.tunnel_ctx(&tunnel) {
                let ready = ControlMessage::Ready {
                    v: PROTOCOL_VERSION,
                    tunnel,
                    bandwidth,
                    max_streams: MAX_STREAMS,
                };
                write_frame(send, &ready).await.ok()?;
                return Some(ctx);
            }
            false
        }
        (
            Some(Admitted::Enrollment { tunnel }),
            ControlMessage::Enroll {
                v,
                tunnel: named,
                key,
                sig,
                ..
            },
        ) if v == PROTOCOL_VERSION
            && named == tunnel
            // why: anyone who later finds the link can derive the enrollment
            // key, so it never becomes a device key.
            && key != remote
            && verify_enroll(&key, &shared.id, &tunnel, &remote, &sig).is_ok() =>
        {
            shared.enroll(&tunnel, &remote, &key)
        }
        _ => false,
    };
    let (reply, code, reason) = if enrolled {
        (ControlMessage::Enrolled, CLOSE_DONE, "")
    } else {
        let auth_failed = ControlMessage::Error {
            code: ERROR_AUTH_FAILED.into(),
        };
        (auth_failed, CLOSE_AUTH_FAILED, ERROR_AUTH_FAILED)
    };
    // why: closing at once could drop the reply before it reaches the client.
    if write_frame(send, &reply).await.is_ok() && send.finish().is_ok() {
        let _ = timeout(shared.hello_timeout, send.stopped()).await;
    }
    conn.close(code, reason.as_bytes());
    None
}

impl Shared {
    /// Counts `conn` as pending, closing the oldest pending one past the cap.
    fn pend(&self, conn: &Connection) {
        let mut pending = self.pending.lock().unwrap();
        pending.push_back(conn.clone());
        if pending.len() > self.max_pending
            && let Some(oldest) = pending.pop_front()
        {
            oldest.close(CLOSE_PROTOCOL_ERROR, b"too many connections without hello");
        }
    }

    /// Stops counting `conn` as pending.
    fn unpend(&self, conn: &Connection) {
        let id = conn.stable_id();
        self.pending.lock().unwrap().retain(|c| c.stable_id() != id);
    }

    /// Counts `conn` as ready, closing its key's oldest ready connection past
    /// [`MAX_CONNECTIONS_PER_KEY`].
    fn add_ready(&self, conn: &Connection) {
        let mut ready = self.ready.lock().unwrap();
        let conns = ready.entry(conn.remote_id()).or_default();
        conns.push_back(conn.clone());
        if conns.len() > MAX_CONNECTIONS_PER_KEY
            && let Some(oldest) = conns.pop_front()
        {
            oldest.close(CLOSE_PROTOCOL_ERROR, b"too many connections");
        }
    }

    /// Stops counting `conn` as ready.
    fn remove_ready(&self, conn: &Connection) {
        let (key, id) = (conn.remote_id(), conn.stable_id());
        let mut ready = self.ready.lock().unwrap();
        if let Some(conns) = ready.get_mut(&key) {
            conns.retain(|c| c.stable_id() != id);
            if conns.is_empty() {
                ready.remove(&key);
            }
        }
    }

    /// Retires `tunnel`'s enrollment key `enrollment` and pins `device` in one
    /// transaction, then reloads admission so the device can connect at once.
    /// False if the key is no longer live.
    // why: short SQLite calls run on the task itself, as in admission; a write
    // waits at most the store's busy timeout.
    fn enroll(&self, tunnel: &str, enrollment: &PublicKey, device: &PublicKey) -> bool {
        let mut store = self.store.lock().unwrap();
        match store.consume_enrollment(tunnel, enrollment, device) {
            Ok(()) => {}
            Err(StoreError::EnrollmentNotLive) => return false,
            Err(e) => {
                tracing::warn!("server: pinning an enrolled device failed: {e}");
                return false;
            }
        }
        if let Err(e) = self.admission.refresh() {
            tracing::warn!("server: reloading allowed keys failed: {e}");
        }
        true
    }

    /// Sets the target and cap of every tunnel served so far to the store's,
    /// if another handle committed since data version `seen`.
    fn reload_caps_if_changed(&self, seen: &mut i64) -> Result<(), StoreError> {
        let store = self.store.lock().unwrap();
        let version = store.data_version()?;
        if version == *seen {
            return Ok(());
        }
        let tunnels = store.tunnels()?;
        let ctxs = self.tunnels.lock().unwrap();
        for tunnel in tunnels {
            if let Some(ctx) = ctxs.get(&tunnel.name) {
                ctx.update(&tunnel);
            }
        }
        *seen = version;
        Ok(())
    }

    /// Reads tunnel `name` from the store and sets its shared context to the
    /// current target and cap, so a changed one applies live.
    fn tunnel_ctx(&self, name: &str) -> Option<(Arc<TunnelCtx>, Option<u64>)> {
        // why: held until the context is set, so the caps watcher can't set a
        // newer target or cap in between and be overwritten with this older one.
        let store = self.store.lock().unwrap();
        let tunnels = store
            .tunnels()
            .inspect_err(|e| tracing::warn!("server: reading tunnels failed: {e}"))
            .ok()?;
        let tunnel = tunnels.into_iter().find(|t| t.name == name)?;
        let ctx = self
            .tunnels
            .lock()
            .unwrap()
            .entry(tunnel.name.clone())
            .or_insert_with(|| {
                let bucket = || TokenBucket::new(tunnel.bandwidth);
                Arc::new(TunnelCtx {
                    name: tunnel.name.clone(),
                    target: Mutex::new((tunnel.target_host.clone(), tunnel.target_port)),
                    up: bucket(),
                    down: bucket(),
                    stream_start_timeout: self.stream_start_timeout,
                    target_connections: Semaphore::new(self.max_target_connections),
                })
            })
            .clone();
        ctx.update(&tunnel);
        drop(store);
        Some((ctx, tunnel.bandwidth))
    }
}

/// Mints a pairing link for `tunnel` on `server`, live for `ttl`. The store
/// keeps only the link's enrollment public key, with `label`.
pub fn mint_link(
    store: &mut Store,
    server: EndpointId,
    relays: Vec<RelayEntry>,
    tunnel: &str,
    ttl: Duration,
    label: Option<String>,
) -> Result<Link, StoreError> {
    let code = new_code();
    let key = enrollment_key(&code, &server).public();
    let expires_at = now() + ttl.as_secs() as i64;
    store.add_enrollment(tunnel, &key, expires_at, label.as_deref())?;
    Ok(Link {
        server,
        relays,
        tunnel: tunnel.into(),
        code,
        label,
    })
}

/// Unix seconds, as the store counts `expires_at`.
fn now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_secs() as i64)
}
