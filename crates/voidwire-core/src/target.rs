//! Target address policy, ported from 0.1's `validateTarget`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Cloud metadata services inside ranges allowed below: Alibaba Cloud
/// (100.100.100.200, in 100.64.0.0/10), and over IPv6 in fc00::/7 AWS IMDS
/// (fd00:ec2::254), GCP (fd20:ce::254) and OCI (fd00:c1::a9fe:a9fe). The
/// usual 169.254.169.254 is link-local.
// why: comparing parsed addresses makes every spelling of one address equal.
const METADATA_ADDRESSES: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
];

/// Why a tunnel target was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// Port 0; `u16` already rules out anything above 65535.
    #[error("port must be 1-65535")]
    Port,
    /// Empty or whitespace-only host.
    #[error("host is required")]
    HostRequired,
    /// Neither an IP address nor `localhost`.
    #[error("target must be an IP address or localhost")]
    NotIp,
    /// Public or otherwise not loopback or private.
    #[error("target must be a loopback or private address")]
    NotPrivate,
    /// Link-local, which includes the usual metadata address 169.254.169.254.
    #[error("link-local addresses are not allowed")]
    LinkLocal,
    /// A cloud metadata service: 100.100.100.200, fd00:ec2::254, fd20:ce::254
    /// or fd00:c1::a9fe:a9fe.
    #[error("cloud metadata addresses are not allowed")]
    Metadata,
}

/// Checks a tunnel target: loopback or private only.
pub fn validate_target(host: &str, port: u16) -> Result<(), TargetError> {
    if port == 0 {
        return Err(TargetError::Port);
    }
    let host = host.trim();
    if host.is_empty() {
        return Err(TargetError::HostRequired);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    let ip = host.parse::<IpAddr>().map_err(|_| TargetError::NotIp)?;
    if METADATA_ADDRESSES.contains(&ip) {
        return Err(TargetError::Metadata);
    }
    match ip {
        IpAddr::V4(ip) if ip.is_loopback() || ip.is_private() => Ok(()),
        // why: 100.64.0.0/10 (CGNAT, Tailscale) by hand; Ipv4Addr::is_shared is unstable.
        IpAddr::V4(ip) if ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64 => Ok(()),
        IpAddr::V4(ip) if ip.is_link_local() => Err(TargetError::LinkLocal),
        IpAddr::V6(ip) if ip.is_loopback() || ip.is_unique_local() => Ok(()),
        IpAddr::V6(ip) if ip.is_unicast_link_local() => Err(TargetError::LinkLocal),
        _ => Err(TargetError::NotPrivate),
    }
}

/// The addresses the server dials for target `host:port`, in order:
/// `127.0.0.1` then `::1` for `localhost`, the address itself for an IP
/// address, and none for any other host, which [`validate_target`] refuses.
// why: never the system resolver, which could send `localhost` off the box
// on a host without it in /etc/hosts.
pub fn dial_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    let host = host.trim();
    let ips = if host.eq_ignore_ascii_case("localhost") {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else {
        host.parse::<IpAddr>().into_iter().collect()
    };
    ips.into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // From 0.1's test/unit.test.ts (tag v0.1.1) "target policy".
    #[test]
    fn allows_loopback_and_private_targets() {
        for (host, port) in [
            ("127.0.0.1", 3000),
            ("localhost", 5432),
            ("::1", 8080),
            ("10.1.2.3", 80),
            ("192.168.1.5", 80),
            ("172.20.0.2", 80),
        ] {
            assert_eq!(validate_target(host, port), Ok(()), "{host}:{port}");
        }
    }

    #[test]
    fn refuses_link_local_public_and_hostname_targets() {
        assert_eq!(
            validate_target("169.254.169.254", 80),
            Err(TargetError::LinkLocal)
        );
        assert_eq!(validate_target("fe80::1", 80), Err(TargetError::LinkLocal));
        assert_eq!(validate_target("8.8.8.8", 53), Err(TargetError::NotPrivate));
        assert_eq!(validate_target("example.com", 80), Err(TargetError::NotIp));
    }

    #[test]
    fn refuses_port_zero_and_empty_host() {
        assert_eq!(validate_target("127.0.0.1", 0), Err(TargetError::Port));
        assert_eq!(validate_target("  ", 80), Err(TargetError::HostRequired));
    }

    // From 0.1's test/target-policy.test.ts (tag v0.1.1): metadata services inside the
    // otherwise allowed private ranges.
    #[test]
    fn refuses_cloud_metadata_addresses_in_every_spelling() {
        for host in [
            "100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2:0:0:0:0:0:254",
            "FD00:EC2::254",
            "fd00:0ec2::0254",
            // GCP (Compute Engine docs) and OCI (VNIC docs) over IPv6.
            "fd20:ce::254",
            "FD20:00CE:0:0:0:0:0:0254",
            "fd00:c1::a9fe:a9fe",
            "fd00:c1::169.254.169.254",
            "fd00:00c1:0:0:0:0:A9FE:A9FE",
        ] {
            assert_eq!(
                validate_target(host, 80),
                Err(TargetError::Metadata),
                "{host}"
            );
        }
    }

    #[test]
    fn dial_addrs_map_localhost_to_loopback_without_resolving() {
        let addrs = |host| -> Vec<String> {
            let addrs = dial_addrs(host, 5432);
            addrs.iter().map(ToString::to_string).collect()
        };
        assert_eq!(addrs("localhost"), ["127.0.0.1:5432", "[::1]:5432"]);
        assert_eq!(addrs("LocalHost"), ["127.0.0.1:5432", "[::1]:5432"]);
        assert_eq!(addrs("10.1.2.3"), ["10.1.2.3:5432"]);
        assert_eq!(addrs("fd00::1"), ["[fd00::1]:5432"]);
        // why: validate_target refuses host names, so none gets resolved.
        assert!(addrs("example.com").is_empty());
    }

    #[test]
    fn still_allows_neighbours_of_metadata_addresses() {
        for host in [
            "100.64.0.1",
            "100.100.100.201",
            "fd00::1",
            "fd00:ec2::253",
            "fd20:ce::253",
            "fd00:c1::a9fe:a9fd",
            "10.0.0.5",
            "127.0.0.1",
            "::1",
        ] {
            assert_eq!(validate_target(host, 80), Ok(()), "{host}");
        }
    }
}
