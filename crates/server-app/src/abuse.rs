//! The keys of abuse limits. They group requests for counting only, and never name an account.

use std::net::IpAddr;

/// The bucket of a client address: an IPv4 address as it is, the /64 prefix of an IPv6 address (one host often has a
/// whole /64), and `-` without an address.
pub fn ip_bucket(ip: Option<&str>) -> String {
    match ip.and_then(|i| i.parse::<IpAddr>().ok()).map(|i| i.to_canonical()) {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        None => "-".into(),
    }
}

/// The bucket of an address's lookup key: the local part without a `+tag`, so `jane+1@example.com` counts as
/// `jane@example.com`. For limits only: the account keeps the address as written.
pub fn address_bucket(key: &str) -> String {
    match key.rsplit_once('@') {
        Some((local, domain)) => {
            let base = local.split_once('+').map_or(local, |(b, _)| b);
            let base = if base.is_empty() { local } else { base };
            format!("{base}@{domain}")
        }
        None => key.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_by_its_64_prefix_and_ipv4_by_address() {
        assert_eq!(ip_bucket(Some("192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_bucket(Some("::ffff:192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_bucket(Some("2001:db8:1:2:aaaa::1")), "2001:db8:1:2::/64");
        assert_eq!(ip_bucket(Some("2001:db8:1:2:bbbb::9")), ip_bucket(Some("2001:db8:1:2::1")));
        assert_ne!(ip_bucket(Some("2001:db8:1:3::1")), ip_bucket(Some("2001:db8:1:2::1")));
        assert_eq!(ip_bucket(None), "-");
        assert_eq!(ip_bucket(Some("nonsense")), "-");
    }

    #[test]
    fn a_plus_tag_counts_as_the_address() {
        assert_eq!(address_bucket("jane+7@example.com"), "jane@example.com");
        assert_eq!(address_bucket("jane+a+b@example.com"), "jane@example.com");
        assert_eq!(address_bucket("jane@example.com"), "jane@example.com");
        assert_eq!(address_bucket("+tag@example.com"), "+tag@example.com");
    }
}
