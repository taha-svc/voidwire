//! Server accept loop and control stream. Design: "Connection setup" and
//! "Enrollment, devices and revocation" in `docs/protocol-v2.md`.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointId, PublicKey, RelayMap};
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
use crate::revoke::revoked;
use crate::store::{Store, StoreError};
use crate::streams::serve_stream;

/// Most data streams open at once, as `ready` announces it.
// why: must match max_concurrent_bidi_streams in endpoint.rs's transport config.
const MAX_STREAMS: u32 = 1024;

/// Close reason when the first message is missing, late or malformed.
const NO_HELLO: &[u8] = b"expected hello or enroll";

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
}

impl ServerOptions {
    /// The design's defaults: `--bind primary`, no relay-only, no port mapping,
    /// [`HELLO_TIMEOUT`] and [`MAX_PENDING`].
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

/// What a data stream of a ready tunnel needs.
pub struct TunnelCtx {
    /// Tunnel name.
    pub name: String,
    /// Target host the server dials.
    pub target_host: String,
    /// Target port.
    pub target_port: u16,
    /// The tunnel's bucket for client to target bytes, shared by all its connections.
    pub up: TokenBucket,
    /// The tunnel's bucket for target to client bytes, shared by all its connections.
    pub down: TokenBucket,
}

/// A running server.
pub struct Server {
    endpoint: Endpoint,
    shared: Arc<Shared>,
}

struct Shared {
    id: EndpointId,
    hello_timeout: Duration,
    max_pending: usize,
    /// Connections that haven't sent their first message, oldest first.
    pending: Mutex<VecDeque<Connection>>,
    /// Every connection past the handshake, by client key and connection id.
    /// why: shutdown closes them all.
    live: Mutex<HashMap<(PublicKey, usize), Connection>>,
    admission: Admission,
    store: Mutex<Store>,
    /// One pair of buckets (up, down) per tunnel name.
    buckets: Mutex<HashMap<String, (TokenBucket, TokenBucket)>>,
}

impl Server {
    /// Binds the endpoint for the home in `options` and spawns the accept loop.
    pub async fn spawn(options: ServerOptions) -> Result<Self, ServerError> {
        let secret_key = load_or_create_server_key(&options.home)?;
        let path = store_path(&options.home);
        let store = Store::open(&path)?;
        let admission = Admission::open(&path)?;
        let endpoint = endpoint::builder(EndpointOptions {
            relays: options.relays,
            secret_key,
            alpns: vec![ALPN.to_vec()],
            relay_only: options.relay_only,
            bind: options.bind,
            portmap: options.portmap,
            ca_tls_config: options.ca_tls_config,
        })
        .await?
        .hooks(admission.clone())
        .bind()
        .await?;
        let shared = Arc::new(Shared {
            id: endpoint.id(),
            hello_timeout: options.hello_timeout,
            max_pending: options.max_pending,
            pending: Mutex::default(),
            live: Mutex::default(),
            admission,
            store: Mutex::new(store),
            buckets: Mutex::default(),
        });
        tokio::spawn(accept_loop(endpoint.clone(), shared.clone()));
        Ok(Self { endpoint, shared })
    }

    /// The server's endpoint, for its id and addresses.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Closes every connection with code 4, shutting down, then the endpoint.
    pub async fn shutdown(self) {
        for conn in self.shared.live.lock().unwrap().values() {
            conn.close(CLOSE_SHUTTING_DOWN, b"shutting down");
        }
        self.endpoint.close().await;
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

    /// Reads tunnel `name` from the store and sets its shared buckets to the
    /// current cap, so a changed cap applies live.
    fn tunnel_ctx(&self, name: &str) -> Option<(Arc<TunnelCtx>, Option<u64>)> {
        let tunnels = self.store.lock().unwrap().tunnels();
        let tunnels = tunnels
            .inspect_err(|e| tracing::warn!("server: reading tunnels failed: {e}"))
            .ok()?;
        let tunnel = tunnels.into_iter().find(|t| t.name == name)?;
        let (up, down) = self
            .buckets
            .lock()
            .unwrap()
            .entry(tunnel.name.clone())
            .or_insert_with(|| {
                let bucket = || TokenBucket::new(tunnel.bandwidth);
                (bucket(), bucket())
            })
            .clone();
        up.set_rate(tunnel.bandwidth);
        down.set_rate(tunnel.bandwidth);
        let ctx = TunnelCtx {
            name: tunnel.name,
            target_host: tunnel.target_host,
            target_port: tunnel.target_port,
            up,
            down,
        };
        Some((Arc::new(ctx), tunnel.bandwidth))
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
