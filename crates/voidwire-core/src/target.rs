//! Target address policy, ported from 0.1's `validateTarget`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Cloud metadata services inside ranges allowed below: Alibaba Cloud
/// (100.100.100.200, in 100.64.0.0/10) and AWS IMDS over IPv6
/// (fd00:ec2::254, in fd00::/8). The usual 169.254.169.254 is link-local.
// why: comparing parsed addresses makes every spelling of one address equal.
const METADATA_ADDRESSES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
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
    /// A cloud metadata service: 100.100.100.200 or fd00:ec2::254.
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
        ] {
            assert_eq!(
                validate_target(host, 80),
                Err(TargetError::Metadata),
                "{host}"
            );
        }
    }

    #[test]
    fn still_allows_neighbours_of_metadata_addresses() {
        for host in [
            "100.64.0.1",
            "100.100.100.201",
            "fd00::1",
            "fd00:ec2::253",
            "10.0.0.5",
            "127.0.0.1",
            "::1",
        ] {
            assert_eq!(validate_target(host, 80), Ok(()), "{host}");
        }
    }
}
