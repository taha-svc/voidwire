//! `migrate`: imports the tunnels, targets and caps of a 0.1 home.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, bail};
use rusqlite::{Connection, OpenFlags};
use voidwire_core::link::is_valid_tunnel_name;
use voidwire_core::server::store_path;
use voidwire_core::store::{Store, Tunnel};
use voidwire_core::target::validate_target;

/// Copies the tunnels in `<from>/voidwire.sqlite`, 0.1's state, into the
/// store of `home`, leaving the 0.1 file as it was. Devices and codes stay
/// behind, since they pinned 0.1's server key.
pub fn migrate(home: &Path, from: &Path) -> anyhow::Result<()> {
    let path = from.join("voidwire.sqlite");
    if !path.exists() {
        bail!(
            "no voidwire 0.1 state at {}; pass --from with the 0.1 home",
            path.display()
        );
    }
    let old = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let read = || -> rusqlite::Result<_> {
        let mut stmt = old.prepare(
            "SELECT name, target_host, target_port, bandwidth_bps FROM tunnels ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            let (port, bandwidth) = (r.get::<_, i64>(2)?, r.get::<_, Option<i64>>(3)?);
            Ok(Tunnel {
                name: r.get(0)?,
                target_host: r.get::<_, String>(1)?.trim().into(),
                // why: out of range becomes 0, which validate_target refuses.
                target_port: u16::try_from(port).unwrap_or(0),
                // why: 0.1 counted 0 as no cap, like NULL.
                bandwidth: bandwidth.filter(|&b| b > 0).map(|b| b as u64),
            })
        })?;
        let tunnels = rows.collect::<Result<Vec<_>, _>>()?;
        let devices: i64 = old.query_row("SELECT count(*) FROM devices", [], |r| r.get(0))?;
        Ok((tunnels, devices))
    };
    let (tunnels, devices) = read().with_context(|| format!("reading {}", path.display()))?;
    DirBuilder::new().recursive(true).mode(0o700).create(home)?;
    let store = Store::open(&store_path(home))?;
    let existing = store.tunnels()?;
    let mut imported = 0;
    for t in &tunnels {
        let name = &t.name;
        if !is_valid_tunnel_name(name) {
            println!("skipped tunnel \"{name}\": invalid tunnel name");
        } else if let Err(e) = validate_target(&t.target_host, t.target_port) {
            let (host, port) = (&t.target_host, t.target_port);
            println!("skipped tunnel \"{name}\": target {host}:{port}: {e}");
        } else if let Some(v2) = existing.iter().find(|v2| v2.name == *name) {
            if v2 == t {
                println!("tunnel \"{name}\" is already imported");
            } else {
                let (v2, old) = (describe(v2), describe(t));
                println!("kept tunnel \"{name}\" -> {v2}, which differs from 0.1's {old}");
            }
        } else {
            store.add_tunnel(t)?;
            imported += 1;
            println!("imported tunnel \"{name}\" -> {}", describe(t));
        }
    }
    let (total, path) = (tunnels.len(), path.display());
    println!("imported {imported} of {total} tunnels from {path}");
    println!(
        "0.1 had {devices} paired device(s), which don't carry over since the server key \
         changed: every device must pair again with a new link from voidwire link"
    );
    Ok(())
}

/// `host:port, cap 2m/s`, or `host:port, no cap`.
fn describe(t: &Tunnel) -> String {
    let cap = t.bandwidth.map_or("no cap".into(), |b| {
        format!("cap {}/s", crate::server_commands::format_rate(b))
    });
    format!("{}:{}, {cap}", t.target_host, t.target_port)
}
