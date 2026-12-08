#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderMap, HeaderValue};
    use std::collections::HashSet;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn xff(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_str(v).expect("header"));
        h
    }

    fn proxies(list: &[&str]) -> HashSet<IpAddr> {
        list.iter().map(|s| ip(s)).collect()
    }

    #[test]
    fn without_trusted_proxies_no_client_is_identified() {
        assert_eq!(client_ip(&xff("203.0.113.5"), &HashSet::new()), None);
        assert_eq!(client_ip(&HeaderMap::new(), &HashSet::new()), None);
    }

    #[test]
    fn the_rightmost_untrusted_entry_is_the_client() {
        let t = proxies(&["127.0.0.1", "10.0.0.2"]);
        // A caller-supplied left entry is ignored: the proxy appended the real one.
        assert_eq!(
            client_ip(&xff("6.6.6.6, 203.0.113.5"), &t),
            Some(ip("203.0.113.5"))
        );
        // Trusted hops on the right are skipped.
        assert_eq!(
            client_ip(&xff("6.6.6.6, 203.0.113.5, 10.0.0.2"), &t),
            Some(ip("203.0.113.5"))
        );
        // An IPv4-mapped IPv6 entry is read as IPv4.
        assert_eq!(
            client_ip(&xff("::ffff:203.0.113.9"), &t),
            Some(ip("203.0.113.9"))
        );
    }

    #[test]
    fn missing_malformed_or_all_trusted_headers_fail_closed() {
        let t = proxies(&["127.0.0.1"]);
        assert_eq!(client_ip(&HeaderMap::new(), &t), None);
        assert_eq!(client_ip(&xff("127.0.0.1"), &t), None);
        assert_eq!(client_ip(&xff("6.6.6.6, not-an-ip"), &t), None);
        assert_eq!(client_ip(&xff(""), &t), None);
        // X-Real-IP is never read: a proxy that does not overwrite it passes
        // a caller's value through.
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(client_ip(&h, &t), None);
    }

    #[test]
    fn the_client_is_visible_only_inside_its_own_call() {
        assert_eq!(current_client(), None);
        let seen = with_client(Some(ip("203.0.113.5")), || {
            let inner = with_client(None, current_client);
            (current_client(), inner)
        });
        assert_eq!(seen, (Some(ip("203.0.113.5")), None));
        assert_eq!(current_client(), None, "restored after the call");
    }

    /// A legacy (metadata-free) sync method sees the request's client while it
    /// runs, and only its own: two requests with different metadata on one
    /// thread never see each other's client.
    #[test]
    fn legacy_sync_methods_see_their_own_requests_client() {
        let mut legacy = jsonrpc_core::IoHandler::new();
        legacy.add_sync_method("who", |_p: jsonrpc_core::Params| {
            Ok(serde_json::json!(current_client().map(|c| c.to_string())))
        });
        let io: jsonrpc_core::MetaIoHandler<RpcMeta> = with_client_metadata(legacy);
        let req = r#"{"jsonrpc":"2.0","method":"who","params":[],"id":1}"#;
        let a = io
            .handle_request_sync(
                req,
                RpcMeta {
                    client: Some(ip("203.0.113.5")),
                },
            )
            .expect("response");
        let b = io
            .handle_request_sync(req, RpcMeta { client: None })
            .expect("response");
        assert!(a.contains("203.0.113.5"), "{a}");
        assert!(b.contains("null"), "{b}");
        assert_eq!(current_client(), None);
    }

    #[test]
    fn the_rpc_source_carries_the_current_client() {
        assert_eq!(
            with_client(Some(ip("198.51.100.1")), source),
            citrate_sequencer::fee_exempt_guard::TxSource::Rpc(Some(ip("198.51.100.1")))
        );
        assert_eq!(
            source(),
            citrate_sequencer::fee_exempt_guard::TxSource::Rpc(None)
        );
    }
}
