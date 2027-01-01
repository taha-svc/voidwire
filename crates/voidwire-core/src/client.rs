//! Client: enrollment from a link, and connecting with a pairing. Design:
//! "Connection setup" and "Enrollment, devices and revocation" in
//! `docs/protocol-v2.md`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::endpoint::{
    BindError, ConnectError, Connection, ConnectionError, RecvStream, SendStream,
};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};

use crate::control::{
    CLOSE_AUTH_FAILED, CLOSE_DONE, CLOSE_REVOKED, ControlError, ControlMessage, PROTOCOL_VERSION,
    read_frame, write_frame,
};
use crate::endpoint::{self, ALPN, BindMode, EndpointOptions, PrimaryBindError};
use crate::enroll::{enrollment_key, sign_enroll};
use crate::link::{Link, RelayEntry, relay_map};
use crate::pairings::{self, Pairing, PairingsError};

/// Why enrolling or connecting failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server refused the key: an unknown, used or expired link, a
    /// revoked device, or a wrong tunnel.
    #[error("the server refused this pairing: auth_failed")]
    AuthFailed,
    /// Reading or saving the pairing failed.
    #[error(transparent)]
    Pairings(#[from] PairingsError),
    /// `--bind primary` found no address.
    #[error(transparent)]
    PrimaryBind(#[from] PrimaryBindError),
    /// Binding the client endpoint failed.
    #[error("binding the client endpoint: {0}")]
    Bind(#[from] BindError),
    /// The connection to the server didn't come up.
    #[error("connecting to the server: {0}")]
    Connect(#[from] ConnectError),
    /// The connection closed.
    #[error("connection to the server lost: {0}")]
    Connection(#[from] ConnectionError),
    /// The control stream failed or carried a malformed frame.
    #[error(transparent)]
    Control(#[from] ControlError),
    /// The server answered with a message that doesn't fit.
    #[error("unexpected reply from the server: {0:?}")]
    Unexpected(Box<ControlMessage>),
}

/// Client endpoint settings for [`enroll`], [`connect`] and
/// [`crate::listener::listen`].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// `--relay-only`: no IP transports, so no peer learns our addresses.
    pub relay_only: bool,
    /// `--bind`.
    pub bind: BindMode,
    /// Roots for the relay's TLS certificate; `None` keeps iroh's default.
    pub ca_tls_config: Option<CaTlsConfig>,
}

impl Default for ClientOptions {
    /// The design's defaults for `connect`: not relay-only, `--bind all`,
    /// iroh's TLS roots.
    fn default() -> Self {
        Self {
            relay_only: false,
            bind: BindMode::All,
            ca_tls_config: None,
        }
    }
}

/// A pairing's connection after `ready`. Close `endpoint` when done.
#[derive(Debug)]
pub struct PairingConnection {
    /// The pairing it connected with.
    pub pairing: Pairing,
    /// The endpoint holding the pairing key.
    pub endpoint: Endpoint,
    /// The connection to the server.
    pub conn: Connection,
    /// The control stream, open for the life of the connection.
    pub control: (SendStream, RecvStream),
    /// The tunnel's cap in bytes per second per direction, `None` for none.
    pub bandwidth: Option<u64>,
    /// Most data streams open at once.
    pub max_streams: u32,
}

/// Enrolls with `link` and saves the pairing in `home`, then connects with it.
/// A pairing `home` already has for the link's server and tunnel is tried
/// first on the link's relays, leaving the link unused, and keeps those relays
/// (or a server rotation `moved` target) once it gets `ready`; only if the
/// server refuses it does `link` enroll a new pairing in its place.
pub async fn enroll(
    home: &Path,
    link: &Link,
    options: &ClientOptions,
) -> Result<PairingConnection, ClientError> {
    if let Some(saved) = pairings::find(home, &link.server, &link.tunnel)? {
        // why: the link's relays (or a redirect target reached through them)
        // are saved only after the server answered with `ready`, so an old link
        // with a swapped relay can't redirect a working pairing.
        let candidate = Pairing {
            relays: link.relays.clone(),
            ..saved.clone()
        };
        match connect(&candidate, options).await {
            Ok(ready)
                if ready.pairing.server != saved.server || ready.pairing.relays != saved.relays =>
            {
                if let Err(e) = persist_pairing(home, &saved, &ready.pairing) {
                    ready.endpoint.close().await;
                    return Err(e.into());
                }
                return Ok(ready);
            }
            Err(e) if refused(&e) => {}
            result => return result,
        }
    }
    let enrollment = enrollment_key(&link.code, &link.server);
    let secret_key = SecretKey::generate();
    let request = ControlMessage::Enroll {
        v: PROTOCOL_VERSION,
        tunnel: link.tunnel.clone(),
        key: secret_key.public(),
        sig: sign_enroll(
            &secret_key,
            &link.server,
            &link.tunnel,
            &enrollment.public(),
        ),
        label: link.label.clone(),
    };
    let pairing = Pairing {
        server: link.server,
        relays: link.relays.clone(),
        tunnel: link.tunnel.clone(),
        label: link.label.clone(),
        secret_key,
        created_at: now(),
    };
    let endpoint = bind(enrollment, &link.relays, options).await?;
    let saved = match open_control(&endpoint, link.server, &link.relays, &request).await {
        Ok((conn, _control, ControlMessage::Enrolled)) => {
            // why: saved before anything else, since the server has pinned the key.
            let saved = pairings::save(home, &pairing).map_err(ClientError::from);
            conn.close(CLOSE_DONE, b"");
            saved
        }
        Ok((_, _, reply)) => Err(ClientError::Unexpected(reply.into())),
        Err(e) => Err(e),
    };
    endpoint.close().await;
    saved?;
    connect(&pairing, options).await
}

/// Result of a single `hello` attempt.
enum ConnectOutcome {
    Ready(Box<PairingConnection>),
    Moved {
        server: EndpointId,
        relays: Vec<RelayEntry>,
    },
}

/// Connects with `pairing` and opens its tunnel: `hello`, then `ready`,
/// following at most one `moved` redirect.
pub async fn connect(
    pairing: &Pairing,
    options: &ClientOptions,
) -> Result<PairingConnection, ClientError> {
    match connect_once(pairing, options).await? {
        ConnectOutcome::Ready(ready) => Ok(*ready),
        ConnectOutcome::Moved { server, relays } => {
            if server == pairing.server || relays.is_empty() {
                return Err(ClientError::Unexpected(
                    ControlMessage::Moved { server, relays }.into(),
                ));
            }
            let moved = Pairing {
                server,
                relays,
                ..pairing.clone()
            };
            match connect_once(&moved, options).await? {
                ConnectOutcome::Ready(ready) => Ok(*ready),
                // why: strict 1-hop limit so a misbehaving server cannot chain
                // redirects.
                ConnectOutcome::Moved { server, relays } => Err(ClientError::Unexpected(
                    ControlMessage::Moved { server, relays }.into(),
                )),
            }
        }
    }
}

/// Connects with `pairing` as [`connect`] does, and persists any server
/// migration or relay update in `home` once `ready` arrives.
pub async fn connect_in(
    home: &Path,
    pairing: &Pairing,
    options: &ClientOptions,
) -> Result<PairingConnection, ClientError> {
    let ready = connect(pairing, options).await?;
    if let Err(e) = persist_pairing(home, pairing, &ready.pairing) {
        ready.endpoint.close().await;
        return Err(e.into());
    }
    Ok(ready)
}

/// Single-hop `hello` exchange with `pairing.server`.
async fn connect_once(
    pairing: &Pairing,
    options: &ClientOptions,
) -> Result<ConnectOutcome, ClientError> {
    let endpoint = bind(pairing.secret_key.clone(), &pairing.relays, options).await?;
    let hello = ControlMessage::Hello {
        v: PROTOCOL_VERSION,
        tunnel: pairing.tunnel.clone(),
    };
    let error = match open_control(&endpoint, pairing.server, &pairing.relays, &hello).await {
        Ok((
            conn,
            control,
            ControlMessage::Ready {
                bandwidth,
                max_streams,
                ..
            },
        )) => {
            return Ok(ConnectOutcome::Ready(Box::new(PairingConnection {
                pairing: pairing.clone(),
                endpoint,
                conn,
                control,
                bandwidth,
                max_streams,
            })));
        }
        Ok((conn, _control, ControlMessage::Moved { server, relays })) => {
            // why: close before returning so two endpoints never hold the same
            // pairing key on the relay at once when following the redirect.
            conn.close(CLOSE_DONE, b"");
            endpoint.close().await;
            return Ok(ConnectOutcome::Moved { server, relays });
        }
        Ok((_, _, reply)) => ClientError::Unexpected(reply.into()),
        Err(e) => e,
    };
    endpoint.close().await;
    Err(error)
}

/// Persists `updated` in `home` when its server or relays differ from `old`.
fn persist_pairing(home: &Path, old: &Pairing, updated: &Pairing) -> Result<(), PairingsError> {
    if updated.server != old.server {
        pairings::migrate(home, &old.server, updated)
    } else if updated.relays != old.relays {
        pairings::save(home, updated)
    } else {
        Ok(())
    }
}

/// A client endpoint for `secret_key` on `relays`.
async fn bind(
    secret_key: SecretKey,
    relays: &[RelayEntry],
    options: &ClientOptions,
) -> Result<Endpoint, ClientError> {
    let options = EndpointOptions {
        relays: relay_map(relays),
        secret_key,
        alpns: vec![],
        relay_only: options.relay_only,
        bind: options.bind,
        portmap: false,
        ca_tls_config: options.ca_tls_config.clone(),
    };
    Ok(endpoint::builder(options).await?.bind().await?)
}

/// Connects to `server` through `relays`, sends `first` on a new control
/// stream and reads the reply. An `error` reply or a close with code 1 is
/// [`ClientError::AuthFailed`].
async fn open_control(
    endpoint: &Endpoint,
    server: EndpointId,
    relays: &[RelayEntry],
    first: &ControlMessage,
) -> Result<(Connection, (SendStream, RecvStream), ControlMessage), ClientError> {
    let relays = relays.iter().map(|r| TransportAddr::Relay(r.url.clone()));
    let addr = EndpointAddr::from_parts(server, relays);
    let conn = match endpoint.connect(addr, ALPN).await {
        Ok(conn) => conn,
        Err(ConnectError::Connection { source, .. }) => return Err(closed(source)),
        Err(e) => return Err(e.into()),
    };
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        write_frame(&mut send, first).await?;
        let reply = read_frame(&mut recv).await?;
        Ok::<_, ClientError>(((send, recv), reply))
    };
    match exchange.await {
        Ok((_, ControlMessage::Error { .. })) => Err(ClientError::AuthFailed),
        Ok((control, reply)) => Ok((conn, control, reply)),
        // why: the admission hook closes a refused key's connection with code
        // 1, which may land only after `connect` returned.
        Err(e) => Err(conn.close_reason().map_or(e, closed)),
    }
}

/// Whether the server refused the pairing: [`ClientError::AuthFailed`] (an
/// `error` reply or a close with code 1), or a close with code 2 for a device
/// revoked as it connected.
fn refused(error: &ClientError) -> bool {
    match error {
        ClientError::AuthFailed => true,
        ClientError::Connection(ConnectionError::ApplicationClosed(close)) => {
            close.error_code == CLOSE_REVOKED
        }
        _ => false,
    }
}

/// [`ClientError::AuthFailed`] for a close with code 1, else the close itself.
fn closed(reason: ConnectionError) -> ClientError {
    match &reason {
        ConnectionError::ApplicationClosed(close) if close.error_code == CLOSE_AUTH_FAILED => {
            ClientError::AuthFailed
        }
        _ => ClientError::Connection(reason),
    }
}

/// Unix seconds.
fn now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |d| d.as_secs() as i64)
}
