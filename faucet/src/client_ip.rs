//! Client-IP attribution for the per-IP cooldown leg and the Turnstile `remoteip`.
//!
//! Forwarding headers are honored only when the TCP peer is a configured trusted proxy
//! (`FAUCET_TRUSTED_PROXIES`). Behind such a proxy, exactly ONE header is read, chosen by
//! `FAUCET_CLIENT_IP_HEADER`:
//!
//! - `x-forwarded-for` (default): the proxy APPENDS the address it saw to the list, so every
//!   entry to the left of it is whatever the client sent. The list is walked from the right,
//!   skipping hops that are themselves trusted proxies, and the first other entry is the
//!   client. An entry that is not an IP address fails closed onto the peer address.
//! - `x-real-ip`: for a proxy that OVERWRITES X-Real-IP with the address it saw (nginx
//!   `proxy_set_header X-Real-IP $remote_addr`). X-Forwarded-For is then ignored, because
//!   such a proxy may pass the client's own X-Forwarded-For through untouched.
//!
//! Reading both headers, or the leftmost X-Forwarded-For entry, lets a client pick its own
//! cooldown key. Every returned address is canonical (an IPv4-mapped IPv6 address becomes
//! IPv4), so one client never has two spellings.

use axum::http::HeaderMap;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

/// The one forwarding header a trusted proxy is known to set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardedHeader {
    /// The proxy appends the address it saw to `X-Forwarded-For`.
    XForwardedFor,
    /// The proxy overwrites `X-Real-IP` with the address it saw.
    XRealIp,
}

impl ForwardedHeader {
    /// Parse `FAUCET_CLIENT_IP_HEADER`. Unset or empty means `x-forwarded-for`; any other
    /// value than the two names is a startup error, never a silent default.
    pub fn from_env(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::XForwardedFor),
            Some(v) if v.eq_ignore_ascii_case("x-forwarded-for") => Ok(Self::XForwardedFor),
            Some(v) if v.eq_ignore_ascii_case("x-real-ip") => Ok(Self::XRealIp),
            Some(v) => Err(format!(
                "FAUCET_CLIENT_IP_HEADER must be x-forwarded-for or x-real-ip, got {v:?}"
            )),
        }
    }
}

/// Parse `FAUCET_TRUSTED_PROXIES` (comma-separated IP addresses). An entry that is not an IP
/// address is a startup error: dropping it silently would leave the operator believing a
/// proxy is trusted when it is not.
pub fn parse_trusted_proxies(raw: Option<&str>) -> Result<HashSet<IpAddr>, String> {
    let mut out = HashSet::new();
    for part in raw.unwrap_or("").split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let ip: IpAddr = p
            .parse()
            .map_err(|_| format!("FAUCET_TRUSTED_PROXIES: {p:?} is not an IP address"))?;
        out.insert(ip.to_canonical());
    }
    Ok(out)
}

/// The client address used as the per-IP cooldown key.
pub fn extract_client_ip(
    headers: &HeaderMap,
    socket_addr: SocketAddr,
    trusted_proxies: &HashSet<IpAddr>,
    header: ForwardedHeader,
) -> String {
    let peer = socket_addr.ip().to_canonical();
    if !trusted_proxies.contains(&peer) {
        // Direct connection or an untrusted hop: every header is client input.
        return peer.to_string();
    }
    match header {
        ForwardedHeader::XForwardedFor => rightmost_untrusted(headers, trusted_proxies)
            .unwrap_or(peer)
            .to_string(),
        ForwardedHeader::XRealIp => real_ip(headers).unwrap_or(peer).to_string(),
    }
}

/// Walk every `X-Forwarded-For` line, in order, from the right. `None` means no usable
/// entry: the header is absent, every entry is a trusted proxy, or the first untrusted entry
/// is not an IP address (fail closed).
fn rightmost_untrusted(headers: &HeaderMap, trusted: &HashSet<IpAddr>) -> Option<IpAddr> {
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        // A line that is not visible ASCII cannot have come from our proxy: fail closed.
        let line = value.to_str().ok()?;
        entries.extend(line.split(','));
    }
    for entry in entries.iter().rev() {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        let ip = e.parse::<IpAddr>().ok()?.to_canonical();
        if trusted.contains(&ip) {
            continue;
        }
        return Some(ip);
    }
    None
}

/// Exactly one `X-Real-IP` value that parses as an IP address, else `None`.
fn real_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let mut values = headers.get_all("x-real-ip").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first
        .to_str()
        .ok()?
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy() -> (SocketAddr, HashSet<IpAddr>) {
        let peer: SocketAddr = "10.0.0.1:443".parse().expect("addr");
        let trusted = parse_trusted_proxies(Some("10.0.0.1")).expect("proxies");
        (peer, trusted)
    }

    #[test]
    fn header_choice_parses_and_rejects_unknown_names() {
        assert_eq!(
            ForwardedHeader::from_env(None),
            Ok(ForwardedHeader::XForwardedFor)
        );
        assert_eq!(
            ForwardedHeader::from_env(Some("  ")),
            Ok(ForwardedHeader::XForwardedFor)
        );
        assert_eq!(
            ForwardedHeader::from_env(Some("X-Real-IP")),
            Ok(ForwardedHeader::XRealIp)
        );
        assert!(ForwardedHeader::from_env(Some("forwarded")).is_err());
        assert!(ForwardedHeader::from_env(Some("x-forwarded-for,x-real-ip")).is_err());
    }

    #[test]
    fn trusted_proxies_reject_a_malformed_entry() {
        assert!(parse_trusted_proxies(None).expect("empty").is_empty());
        let ok = parse_trusted_proxies(Some(" 10.0.0.1 , ::ffff:10.0.0.2,")).expect("ok");
        assert!(ok.contains(&"10.0.0.2".parse::<IpAddr>().expect("ip")));
        assert_eq!(ok.len(), 2);
        assert!(parse_trusted_proxies(Some("10.0.0.1, 10.0.0.0/8")).is_err());
        assert!(parse_trusted_proxies(Some("proxy.internal")).is_err());
    }

    /// A proxy that overwrites X-Real-IP may pass the client's X-Forwarded-For through, so
    /// in `x-real-ip` mode X-Forwarded-For must never be read.
    #[test]
    fn real_ip_mode_ignores_forwarded_for() {
        let (peer, trusted) = proxy();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6".parse().expect("hv"));
        h.insert("x-real-ip", "203.0.113.9".parse().expect("hv"));
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XRealIp),
            "203.0.113.9"
        );
        // No X-Real-IP from the proxy: the proxy's own bucket, never the client's XFF.
        h.remove("x-real-ip");
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XRealIp),
            "10.0.0.1"
        );
    }

    /// In `x-forwarded-for` mode a client-sent X-Real-IP is never read.
    #[test]
    fn forwarded_for_mode_ignores_real_ip() {
        let (peer, trusted) = proxy();
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "6.6.6.6".parse().expect("hv"));
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XForwardedFor),
            "10.0.0.1"
        );
    }

    /// Two X-Real-IP lines or a non-address value: fail closed onto the peer.
    #[test]
    fn real_ip_mode_fails_closed_on_ambiguous_values() {
        let (peer, trusted) = proxy();
        let mut h = HeaderMap::new();
        h.append("x-real-ip", "6.6.6.6".parse().expect("hv"));
        h.append("x-real-ip", "203.0.113.9".parse().expect("hv"));
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XRealIp),
            "10.0.0.1"
        );
        let mut g = HeaderMap::new();
        g.insert("x-real-ip", "unknown".parse().expect("hv"));
        assert_eq!(
            extract_client_ip(&g, peer, &trusted, ForwardedHeader::XRealIp),
            "10.0.0.1"
        );
    }

    /// Every entry is one of our proxies: the request is attributed to the peer.
    #[test]
    fn all_trusted_hops_fall_back_to_peer() {
        let (peer, trusted) = proxy();
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "10.0.0.1, ,10.0.0.1".parse().expect("hv"),
        );
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XForwardedFor),
            "10.0.0.1"
        );
    }

    /// The trust check itself is canonical: a dual-stack listener reports an IPv4 proxy as
    /// an IPv4-mapped IPv6 peer.
    #[test]
    fn mapped_peer_matches_ipv4_trusted_proxy() {
        let (_, trusted) = proxy();
        let peer: SocketAddr = "[::ffff:10.0.0.1]:443".parse().expect("addr");
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "6.6.6.6, 203.0.113.9".parse().expect("hv"),
        );
        assert_eq!(
            extract_client_ip(&h, peer, &trusted, ForwardedHeader::XForwardedFor),
            "203.0.113.9"
        );
        // An untrusted peer is reported canonically too.
        let direct: SocketAddr = "[::ffff:198.51.100.4]:5000".parse().expect("addr");
        assert_eq!(
            extract_client_ip(&h, direct, &trusted, ForwardedHeader::XForwardedFor),
            "198.51.100.4"
        );
    }
}
