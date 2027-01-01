//! Server accept loop and control stream. Design: "Connection setup" and
//! "Enrollment, devices and revocation" in `docs/protocol-v2.md`.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointId, PublicKey, RelayMap, SecretKey};
use n0_future::task::AbortOnDropHandle;
use netwatch::interfaces::State;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};

use crate::admission::{Admission, Admitted};
use crate::bandwidth::TokenBucket;
use crate::control::{
    CLOSE_AUTH_FAILED, CLOSE_DONE, CLOSE_MOVED, CLOSE_PROTOCOL_ERROR, CLOSE_REVOKED,
    CLOSE_SHUTTING_DOWN, ControlMessage, ERROR_AUTH_FAILED, HELLO_TIMEOUT, MAX_PENDING,
    PROTOCOL_VERSION, RESET_TUNNEL_CLOSING, read_frame, write_frame,
};
use crate::endpoint::{self, ALPN, BindMode, EndpointOptions, PrimaryBindError};
use crate::enroll::{enrollment_key, new_code, verify_enroll};
use crate::home::{
    HomeError, load_old_server_key, load_or_create_server_key, load_server_key, lock_key_exclusive,
    remove_old_server_key_if_matches,
};
use crate::link::{Link, RelayEntry};
use crate::netchange::{POLL_INTERVAL, Primary, needs_rebuild, primary};
use crate::revoke::revoked;
use crate::store::{KeyRotation, Store, StoreError, Tunnel};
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
    /// Relay entries advertised in `ControlMessage::Moved`. When `None`,
    /// derived from `relays`.
    pub relay_entries: Option<Vec<RelayEntry>>,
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
            relay_entries: None,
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

/// Every connection past the handshake on one endpoint, by client key and
/// connection id. why: per-endpoint so closing or rotating one endpoint never
/// touches another endpoint's connections.
type LiveConns = Arc<Mutex<HashMap<(PublicKey, usize), Connection>>>;

/// A relay-only endpoint serving `moved` for a rotated-out server key until
/// `grace_until`.
struct GraceEndpoint {
    id: EndpointId,
    grace_until: i64,
    endpoint: Endpoint,
    live: LiveConns,
    expiry: AbortOnDropHandle<()>,
}

struct Shared {
    home: PathBuf,
    moved_relays: Vec<RelayEntry>,
    /// The current primary endpoint and its live connections; a rebuild or key
    /// rotation replaces both.
    endpoint: Mutex<(Endpoint, LiveConns)>,
    /// The active grace endpoint for the previous server key, if any.
    grace: Mutex<Option<GraceEndpoint>>,
    /// What the primary endpoint is built from. why: held through every
    /// endpoint lifecycle mutation (primary rebuild, key rotation, grace
    /// start/stop, expiry, shutdown), so none of them ever overlap.
    rebuild: tokio::sync::Mutex<EndpointOptions>,
    hello_timeout: Duration,
    max_pending: usize,
    stream_start_timeout: Duration,
    max_target_connections: usize,
    /// Primary connections that haven't sent their first message, oldest first.
    pending: Mutex<VecDeque<Connection>>,
    /// Grace connections that haven't sent their first message, oldest first.
    grace_pending: Mutex<VecDeque<Connection>>,
    /// Connections past `ready`, by client key, oldest first.
    ready: Mutex<HashMap<PublicKey, VecDeque<Connection>>>,
    admission: Admission,
    store: Mutex<Store>,
    /// Every tunnel served so far, by name.
    tunnels: Mutex<HashMap<String, Arc<TunnelCtx>>>,
}

impl Server {
    /// Binds the endpoint for the home in `options` and spawns the accept loop.
    pub async fn spawn(options: ServerOptions) -> Result<Self, ServerError> {
        let secret_key = load_or_create_server_key(&options.home)?;
        let active_id = secret_key.public();
        let path = store_path(&options.home);
        let store = Store::open(&path)?;
        // why: read before any connection makes a tunnel context, so no change
        // goes unseen.
        let caps_version = store.data_version()?;
        let rotation = store.key_rotation()?;
        let admission = Admission::open(&path)?;
        let moved_relays = options
            .relay_entries
            .unwrap_or_else(|| crate::link::relay_entries(&options.relays));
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
        let live = LiveConns::default();
        let shared = Arc::new(Shared {
            home: options.home,
            moved_relays,
            endpoint: Mutex::new((endpoint.clone(), live.clone())),
            grace: Mutex::new(None),
            rebuild: tokio::sync::Mutex::new(endpoint_options.clone()),
            hello_timeout: options.hello_timeout,
            max_pending: options.max_pending,
            stream_start_timeout: options.stream_start_timeout,
            max_target_connections: options.max_target_connections,
            pending: Mutex::default(),
            grace_pending: Mutex::default(),
            ready: Mutex::default(),
            admission,
            store: Mutex::new(store),
            tunnels: Mutex::default(),
        });
        tokio::spawn(accept_loop(endpoint, live, shared.clone()));
        if let Some(rot) = rotation
            && let (Some(old_id), Some(grace_until)) = (rot.old_server, rot.grace_until)
            && grace_until > now()
            && old_id != active_id
        {
            match load_old_server_key(&shared.home) {
                Ok(Some(old_key)) if old_key.public() == old_id => {
                    if let Err(e) =
                        start_grace(&shared, &endpoint_options, old_key, grace_until).await
                    {
                        tracing::warn!("server: starting grace endpoint failed: {e}");
                    }
                }
                Ok(Some(old_key)) => {
                    tracing::warn!(
                        "server: server.key.old holds {} instead of grace key {old_id}",
                        old_key.public()
                    );
                }
                Ok(None) => {
                    tracing::warn!("server: server.key.old missing for active grace key {old_id}");
                }
                Err(e) => {
                    tracing::warn!("server: reading server.key.old failed: {e}");
                }
            }
        } else {
            cleanup_expired_old_key(&shared.home, None, active_id);
        }
        let watch = bound.map(|bound| {
            AbortOnDropHandle::new(tokio::spawn(watch_primary(shared.clone(), bound)))
        });
        let caps = AbortOnDropHandle::new(tokio::spawn(watch_store(shared.clone(), caps_version)));
        Ok(Self {
            shared,
            watch,
            caps,
        })
    }

    /// The server's current endpoint, for its id and addresses. A rebuild
    /// replaces it; a key rotation changes its id too.
    pub fn endpoint(&self) -> Endpoint {
        self.shared.endpoint.lock().unwrap().0.clone()
    }

    /// The grace endpoint serving `moved` for a rotated-out server key, if active.
    pub fn grace_endpoint(&self) -> Option<Endpoint> {
        self.shared
            .grace
            .lock()
            .unwrap()
            .as_ref()
            .map(|g| g.endpoint.clone())
    }

    /// Synchronizes the running server immediately with the store's current
    /// key rotation state.
    pub async fn reload_key(&self) -> Result<(), ServerError> {
        let rotation = self.shared.store.lock().unwrap().key_rotation()?;
        let _ = sync_key_rotation(&self.shared, rotation).await?;
        Ok(())
    }

    /// Rebuilds the endpoint as a `--bind primary` network change does: binds
    /// a new one with the same key, relays and hooks, then closes the old one,
    /// dropping its connections. Clients reconnect.
    pub async fn rebuild_endpoint(&self) -> Result<(), ServerError> {
        rebuild(&self.shared).await
    }

    /// Closes every connection with code 4, shutting down, then the primary
    /// and grace endpoints. Leaves `server.key.old` on disk so a restart can
    /// resume an active grace window.
    pub async fn shutdown(self) {
        let _rebuild = self.shared.rebuild.lock().await;
        drop(self.watch);
        drop(self.caps);
        let (endpoint, live) = {
            let guard = self.shared.endpoint.lock().unwrap();
            (guard.0.clone(), guard.1.clone())
        };
        close_live(&live, CLOSE_SHUTTING_DOWN, b"shutting down");
        endpoint.close().await;
        stop_grace(&self.shared, b"shutting down").await;
    }
}

/// Binds a server endpoint from `options` with the admission hook.
async fn bind(options: EndpointOptions, admission: &Admission) -> Result<Endpoint, ServerError> {
    let builder = endpoint::builder(options).await?;
    Ok(builder.hooks(admission.clone()).bind().await?)
}

/// Binds a relay-only grace endpoint for a rotated-out server key.
// why: the grace endpoint only redirects already-pinned devices via `moved`, so
// it exposes no IP addresses and admits no enrollment keys.
async fn bind_grace(
    base: &EndpointOptions,
    old_key: SecretKey,
    admission: &Admission,
) -> Result<Endpoint, ServerError> {
    let options = EndpointOptions {
        relays: base.relays.clone(),
        secret_key: old_key,
        alpns: vec![ALPN.to_vec()],
        relay_only: true,
        bind: BindMode::All,
        portmap: false,
        ca_tls_config: base.ca_tls_config.clone(),
    };
    let builder = endpoint::builder(options).await?;
    Ok(builder.hooks(admission.devices_only()).bind().await?)
}

fn close_live(live: &LiveConns, code: VarInt, reason: &[u8]) {
    for conn in live.lock().unwrap().values() {
        conn.close(code, reason);
    }
}

async fn start_grace(
    shared: &Arc<Shared>,
    base: &EndpointOptions,
    old_key: SecretKey,
    grace_until: i64,
) -> Result<(), ServerError> {
    let old_id = old_key.public();
    let grace_ep = bind_grace(base, old_key, &shared.admission).await?;
    let grace_live = LiveConns::default();
    tokio::spawn(grace_accept_loop(
        grace_ep.clone(),
        grace_live.clone(),
        shared.clone(),
    ));
    let expiry = spawn_grace_expiry(shared.clone(), old_id, grace_until);
    *shared.grace.lock().unwrap() = Some(GraceEndpoint {
        id: old_id,
        grace_until,
        endpoint: grace_ep,
        live: grace_live,
        expiry,
    });
    Ok(())
}

async fn stop_grace(shared: &Shared, reason: &[u8]) -> Option<EndpointId> {
    let g = shared.grace.lock().unwrap().take()?;
    drop(g.expiry);
    close_live(&g.live, CLOSE_SHUTTING_DOWN, reason);
    g.endpoint.close().await;
    Some(g.id)
}

fn spawn_grace_expiry(
    shared: Arc<Shared>,
    old_id: EndpointId,
    grace_until: i64,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let remaining = grace_until.saturating_sub(now());
            if remaining <= 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(remaining as u64)).await;
        }
        let _opts = shared.rebuild.lock().await;
        let expired = {
            let mut grace = shared.grace.lock().unwrap();
            match grace.as_ref() {
                Some(g) if g.id == old_id && g.grace_until <= now() => grace.take(),
                _ => None,
            }
        };
        let Some(g) = expired else { return };
        let active_id = shared.endpoint.lock().unwrap().0.id();
        close_live(&g.live, CLOSE_SHUTTING_DOWN, b"grace period ended");
        g.endpoint.close().await;
        cleanup_expired_old_key(&shared.home, Some(old_id), active_id);
        // why: `g.expiry` drops at scope exit with no further awaits, so this
        // task finishes cleanup before detaching instead of aborting itself.
    }))
}

/// Removes `<home>/server.key.old` under the exclusive key lock if it is stale
/// or matches `expected` and is not the active primary key.
fn cleanup_expired_old_key(home: &Path, expected: Option<EndpointId>, active_id: EndpointId) {
    let old = match load_old_server_key(home) {
        Ok(Some(old)) => old,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!("server: reading server.key.old failed: {e}");
            return;
        }
    };
    let old_id = old.public();
    let should_remove = match expected {
        Some(expected_id) => old_id == expected_id && old_id != active_id,
        None => old_id != active_id,
    };
    if !should_remove {
        return;
    }
    let lock = match lock_key_exclusive(home) {
        Ok(lock) => lock,
        Err(e) => {
            tracing::warn!("server: locking key file to clean up server.key.old failed: {e}");
            return;
        }
    };
    if let Err(e) = remove_old_server_key_if_matches(home, &old_id, &lock) {
        tracing::warn!("server: removing server.key.old failed: {e}");
    }
}

/// Swaps in a freshly bound endpoint and accepts on it, then closes the old one.
// why: binding first keeps the old endpoint serving if the bind fails.
async fn rebuild(shared: &Arc<Shared>) -> Result<(), ServerError> {
    let options = shared.rebuild.lock().await;
    let endpoint = bind(options.clone(), &shared.admission).await?;
    let new_live = LiveConns::default();
    let (old, old_live) = std::mem::replace(
        &mut *shared.endpoint.lock().unwrap(),
        (endpoint.clone(), new_live.clone()),
    );
    tokio::spawn(accept_loop(endpoint, new_live, shared.clone()));
    close_live(&old_live, CLOSE_SHUTTING_DOWN, b"shutting down");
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

struct StoreSnapshot {
    version: i64,
    tunnels: Vec<Tunnel>,
    rotation: Option<KeyRotation>,
}

/// Applies tunnel changes and server key rotations each time another handle
/// commits after data version `seen`.
// why: the server's own handle suffices, since its own writes, which leave
// the data version unchanged, are enrollments and never change a tunnel or
// rotation. Store locks are always dropped before awaiting rotation work.
async fn watch_store(shared: Arc<Shared>, mut seen: i64) {
    loop {
        tokio::time::sleep(CAPS_INTERVAL).await;
        let snapshot = {
            let store = shared.store.lock().unwrap();
            let result = (|| -> Result<Option<StoreSnapshot>, StoreError> {
                let version = store.data_version()?;
                if version == seen {
                    return Ok(None);
                }
                Ok(Some(StoreSnapshot {
                    version,
                    tunnels: store.tunnels()?,
                    rotation: store.key_rotation()?,
                }))
            })();
            match result {
                Ok(Some(snap)) => {
                    let ctxs = shared.tunnels.lock().unwrap();
                    for tunnel in snap.tunnels {
                        if let Some(ctx) = ctxs.get(&tunnel.name) {
                            ctx.update(&tunnel);
                        }
                    }
                    Some((snap.version, snap.rotation))
                }
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!("server: reading store updates failed: {e}");
                    None
                }
            }
        };
        let Some((version, rotation)) = snapshot else {
            continue;
        };
        match sync_key_rotation(&shared, rotation).await {
            Ok(true) => seen = version,
            Ok(false) => {
                tracing::debug!("server: key rotation state not ready yet, will retry");
            }
            Err(e) => {
                tracing::warn!("server: syncing key rotation failed: {e}");
            }
        }
    }
}

/// Reconciles the running primary and grace endpoints with `rotation` from the
/// store. Returns `Ok(false)` when on-disk keys do not match yet so the caller
/// retries on the next poll.
async fn sync_key_rotation(
    shared: &Arc<Shared>,
    rotation: Option<KeyRotation>,
) -> Result<bool, ServerError> {
    let mut opts = shared.rebuild.lock().await;
    let current_id = shared.endpoint.lock().unwrap().0.id();

    if let Some(ref rot) = rotation
        && rot.new_server != current_id
    {
        let disk_key = load_server_key(&shared.home)?;
        let Some(new_key) = disk_key.filter(|k| k.public() == rot.new_server) else {
            tracing::warn!(
                "server: server.key does not match rotated key {} yet, will retry",
                rot.new_server
            );
            return Ok(false);
        };
        if let Err(e) = shared.admission.refresh() {
            tracing::warn!("server: reloading allowed keys failed: {e}");
        }
        opts.secret_key = new_key;
        let new_endpoint = bind(opts.clone(), &shared.admission).await?;
        let _ = timeout(Duration::from_secs(5), new_endpoint.online()).await;
        let new_live = LiveConns::default();
        let (old_primary, old_live) = std::mem::replace(
            &mut *shared.endpoint.lock().unwrap(),
            (new_endpoint.clone(), new_live.clone()),
        );
        tokio::spawn(accept_loop(new_endpoint, new_live, shared.clone()));
        stop_grace(shared, b"server key rotated").await;

        let old_id = old_primary.id();
        // why: verify server.key.old before closing old_live so we never send
        // CLOSE_MOVED when no grace endpoint will come up to answer it.
        let grace_key = if rot.old_server == Some(old_id)
            && let Some(grace_until) = rot.grace_until.filter(|&u| u > now())
        {
            match load_old_server_key(&shared.home)? {
                Some(old_key) if old_key.public() == old_id => Some((old_key, grace_until)),
                Some(old_key) => {
                    tracing::warn!(
                        "server: server.key.old holds {} instead of rotated key {old_id}",
                        old_key.public()
                    );
                    None
                }
                None => {
                    tracing::warn!("server: server.key.old missing for rotated key {old_id}");
                    None
                }
            }
        } else {
            None
        };
        let (code, reason) = if grace_key.is_some() {
            (CLOSE_MOVED, b"moved".as_slice())
        } else {
            (CLOSE_SHUTTING_DOWN, b"server key rotated".as_slice())
        };
        close_live(&old_live, code, reason);
        // why: close old_primary before binding grace_ep so two endpoints never
        // hold the same key on the relay at once.
        old_primary.close().await;
        if let Some((old_key, grace_until)) = grace_key {
            start_grace(shared, &opts, old_key, grace_until).await?;
        } else {
            cleanup_expired_old_key(&shared.home, Some(old_id), opts.secret_key.public());
        }
        return Ok(true);
    }

    let running_grace = shared
        .grace
        .lock()
        .unwrap()
        .as_ref()
        .map(|g| (g.id, g.grace_until));
    let desired = rotation
        .and_then(|r| Some((r.old_server?, r.grace_until?)))
        .filter(|(old_id, until)| *old_id != current_id && *until > now());
    if let Some((run_id, run_until)) = running_grace
        && desired != Some((run_id, run_until))
    {
        stop_grace(shared, b"grace period ended").await;
        if desired.map(|(id, _)| id) != Some(run_id) {
            cleanup_expired_old_key(&shared.home, Some(run_id), current_id);
        }
    }
    let grace_is_none = shared.grace.lock().unwrap().is_none();
    if grace_is_none && let Some((old_id, until)) = desired {
        match load_old_server_key(&shared.home)? {
            Some(old_key) if old_key.public() == old_id => {
                start_grace(shared, &opts, old_key, until).await?;
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// Spawns a task per connection the admission hook lets in.
async fn accept_loop(endpoint: Endpoint, live: LiveConns, shared: Arc<Shared>) {
    let server_id = endpoint.id();
    while let Some(incoming) = endpoint.accept().await {
        let shared = shared.clone();
        let live = live.clone();
        tokio::spawn(async move {
            // why: an error here is a key the admission hook rejected.
            let Ok(conn) = incoming.await else { return };
            let id = (conn.remote_id(), conn.stable_id());
            live.lock().unwrap().insert(id, conn.clone());
            serve_connection(&shared, server_id, &conn).await;
            live.lock().unwrap().remove(&id);
        });
    }
}

/// Spawns a task per pinned-device connection the grace endpoint admits.
async fn grace_accept_loop(endpoint: Endpoint, live: LiveConns, shared: Arc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        let shared = shared.clone();
        let live = live.clone();
        tokio::spawn(async move {
            // why: an error here is a key the devices-only admission hook rejected.
            let Ok(conn) = incoming.await else { return };
            let id = (conn.remote_id(), conn.stable_id());
            live.lock().unwrap().insert(id, conn.clone());
            serve_grace_connection(&shared, &conn).await;
            live.lock().unwrap().remove(&id);
        });
    }
}

/// Runs one connection on the grace endpoint: answers a valid `hello` with
/// `moved`, or rejects anything else with `auth_failed`.
async fn serve_grace_connection(shared: &Shared, conn: &Connection) {
    pend_in(&shared.grace_pending, shared.max_pending, conn);
    let deadline = Instant::now() + shared.hello_timeout;
    let Ok(Ok((mut send, mut recv))) = timeout_at(deadline, conn.accept_bi()).await else {
        unpend_in(&shared.grace_pending, conn);
        return conn.close(CLOSE_PROTOCOL_ERROR, NO_HELLO);
    };
    tokio::select! {
        () = answer_grace(shared, conn, deadline, &mut send, &mut recv) => {}
        () = reset_streams(conn) => unpend_in(&shared.grace_pending, conn),
    }
}

/// Reads and answers the first control message on the grace endpoint, due by
/// `deadline`.
async fn answer_grace(
    shared: &Shared,
    conn: &Connection,
    deadline: Instant,
    send: &mut SendStream,
    recv: &mut RecvStream,
) {
    let first = timeout_at(deadline, read_frame(recv)).await;
    unpend_in(&shared.grace_pending, conn);
    let Ok(Ok(msg)) = first else {
        conn.close(CLOSE_PROTOCOL_ERROR, NO_HELLO);
        return;
    };
    let remote = conn.remote_id();
    let is_valid = matches!(
        (shared.admission.admitted(&remote), msg),
        (Some(Admitted::Device { tunnel }), ControlMessage::Hello { v, tunnel: named })
            if v == PROTOCOL_VERSION && named == tunnel && shared.tunnel_exists(&tunnel)
    );
    let (reply, code, reason) = if is_valid {
        let server = shared.endpoint.lock().unwrap().0.id();
        let moved = ControlMessage::Moved {
            server,
            relays: shared.moved_relays.clone(),
        };
        (moved, CLOSE_MOVED, b"moved".as_slice())
    } else {
        let auth_failed = ControlMessage::Error {
            code: ERROR_AUTH_FAILED.into(),
        };
        (auth_failed, CLOSE_AUTH_FAILED, ERROR_AUTH_FAILED.as_bytes())
    };
    // why: closing at once could drop the reply before it reaches the client.
    if write_frame(send, &reply).await.is_ok() && send.finish().is_ok() {
        let _ = timeout(shared.hello_timeout, send.stopped()).await;
    }
    conn.close(code, reason);
}

/// Runs one connection: its first message, then its data streams until it closes.
async fn serve_connection(shared: &Shared, server_id: EndpointId, conn: &Connection) {
    shared.pend(conn);
    let deadline = Instant::now() + shared.hello_timeout;
    let Ok(Ok((mut send, mut recv))) = timeout_at(deadline, conn.accept_bi()).await else {
        shared.unpend(conn);
        return conn.close(CLOSE_PROTOCOL_ERROR, NO_HELLO);
    };
    // why: the client opens data streams only after `ready`; any that come
    // sooner are reset.
    let ctx = tokio::select! {
        ctx = answer_first(shared, server_id, conn, deadline, &mut send, &mut recv) => ctx,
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
    server_id: EndpointId,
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
            && verify_enroll(&key, &server_id, &tunnel, &remote, &sig).is_ok() =>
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

/// Counts `conn` as pending in `pending`, closing the oldest pending one past
/// `max_pending`.
fn pend_in(pending: &Mutex<VecDeque<Connection>>, max_pending: usize, conn: &Connection) {
    let mut pending = pending.lock().unwrap();
    pending.push_back(conn.clone());
    if pending.len() > max_pending
        && let Some(oldest) = pending.pop_front()
    {
        oldest.close(CLOSE_PROTOCOL_ERROR, b"too many connections without hello");
    }
}

/// Stops counting `conn` as pending in `pending`.
fn unpend_in(pending: &Mutex<VecDeque<Connection>>, conn: &Connection) {
    let id = conn.stable_id();
    pending.lock().unwrap().retain(|c| c.stable_id() != id);
}

impl Shared {
    /// Counts `conn` as pending, closing the oldest pending one past the cap.
    fn pend(&self, conn: &Connection) {
        pend_in(&self.pending, self.max_pending, conn);
    }

    /// Stops counting `conn` as pending.
    fn unpend(&self, conn: &Connection) {
        unpend_in(&self.pending, conn);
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

    /// Whether tunnel `name` currently exists in the store.
    fn tunnel_exists(&self, name: &str) -> bool {
        self.store
            .lock()
            .unwrap()
            .tunnels()
            .inspect_err(|e| tracing::warn!("server: reading tunnels failed: {e}"))
            .is_ok_and(|ts| ts.iter().any(|t| t.name == name))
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
