//! `VOIDWIRE_RELAY_CA`: a PEM file of extra roots for the relay's TLS
//! certificate, for relays with a private CA.

use std::path::PathBuf;

use anyhow::{Context, bail};
use iroh_relay::tls::CaTlsConfig;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

/// The variable naming the PEM file.
pub const RELAY_CA_ENV: &str = "VOIDWIRE_RELAY_CA";

/// `$VOIDWIRE_RELAY_CA`, unless it is unset or empty.
pub fn relay_ca_path() -> Option<PathBuf> {
    let path = std::env::var_os(RELAY_CA_ENV).filter(|p| !p.is_empty());
    path.map(PathBuf::from)
}

/// iroh's default roots plus the certificates in `$VOIDWIRE_RELAY_CA`, or
/// `None` when it is unset. An unreadable file, or one without a
/// certificate, is an error.
pub fn relay_ca_tls_config() -> anyhow::Result<Option<CaTlsConfig>> {
    let Some(path) = relay_ca_path() else {
        return Ok(None);
    };
    let roots = CertificateDer::pem_file_iter(&path)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .with_context(|| format!("{RELAY_CA_ENV}: reading {}", path.display()))?;
    if roots.is_empty() {
        bail!("{RELAY_CA_ENV}: no certificates in {}", path.display());
    }
    Ok(Some(CaTlsConfig::default().with_extra_roots(roots)))
}
