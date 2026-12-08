//! Per-request JSON-RPC client identity for the TOK1B zero-fee transaction class.
//!
//! The zero-fee class (`citrate_sequencer::fee_exempt_guard`) is rate-limited per RPC client,
//! so the transaction-submitting methods must know which client sent the request.
//! `jsonrpc-http-server` exposes no TCP peer address, so the client is the rightmost
//! `X-Forwarded-For` entry that is not a configured trusted proxy (the proxy appends the real
//! peer; entries a caller sends itself sit to the left and are never used). Without trusted
//! proxies, or without a usable entry, there is no client: the zero-fee class then refuses the
//! submission (fail closed). `X-Real-IP` is never read (a proxy that does not overwrite it
//! passes a caller's value through).
//!
//! The client travels as real per-request metadata ([`RpcMeta`], read by a
//! `MetaExtractor`). The existing methods are metadata-free (`IoHandler`), so
//! [`with_client_metadata`] wraps each one: the wrapper publishes the request's client for
//! the duration of that one synchronous call ([`with_client`]) and restores the previous
//! value before returning. A synchronous method runs to completion inside `call`, on the
//! calling thread, so it sees its own request's client and no other; an asynchronous method
//! that reads it after an await sees none (fail closed for the zero-fee class).

use jsonrpc_http_server::hyper;
use std::cell::Cell;
use std::collections::HashSet;
use std::net::IpAddr;

/// Per-request metadata: the identified client, if any.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RpcMeta {
    pub client: Option<IpAddr>,
}

impl jsonrpc_core::Metadata for RpcMeta {}

/// The client address of a request whose forwarding headers are `headers`: the rightmost
/// `X-Forwarded-For` entry that is not in `trusted_proxies`. `None` when no proxy is trusted,
/// the header is absent or empty, every entry is trusted, or the first untrusted entry from
/// the right does not parse. IPv4-mapped IPv6 entries are read as IPv4.
pub fn client_ip(headers: &hyper::HeaderMap, trusted_proxies: &HashSet<IpAddr>) -> Option<IpAddr> {
    if trusted_proxies.is_empty() {
        return None;
    }
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        entries.extend(value.to_str().ok()?.split(','));
    }
    for entry in entries.iter().rev() {
        let ip: IpAddr = entry.trim().parse().ok()?;
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if !trusted_proxies.contains(&ip) {
            return Some(ip);
        }
    }
    None
}

thread_local! {
    // Set only for the duration of one synchronous method call (see the module doc).
    static CURRENT: Cell<Option<IpAddr>> = const { Cell::new(None) };
}

/// Run `f` with `client` published as the current request's client, restoring the previous
/// value afterwards.
pub fn with_client<R>(client: Option<IpAddr>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<IpAddr>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(CURRENT.with(|c| c.replace(client)));
    f()
}

/// The current request's client (inside a wrapped synchronous method), else `None`.
pub fn current_client() -> Option<IpAddr> {
    CURRENT.with(|c| c.get())
}

/// The mempool ingress source of the current request.
pub fn source() -> citrate_sequencer::fee_exempt_guard::TxSource {
    citrate_sequencer::fee_exempt_guard::TxSource::Rpc(current_client())
}

/// Wrap every method of a metadata-free handler so it runs with its request's client
/// published ([`with_client`]). Aliases are kept; notifications get the same wrapper.
pub fn with_client_metadata<S: jsonrpc_core::Middleware<RpcMeta>>(
    legacy: jsonrpc_core::IoHandler,
) -> jsonrpc_core::MetaIoHandler<RpcMeta, S>
where
    S: Default,
{
    let mut io = jsonrpc_core::MetaIoHandler::<RpcMeta, S>::with_middleware(S::default());
    extend_with_client_metadata(&mut io, legacy);
    io
}

/// [`with_client_metadata`] into an existing handler.
pub fn extend_with_client_metadata<S: jsonrpc_core::Middleware<RpcMeta>>(
    io: &mut jsonrpc_core::MetaIoHandler<RpcMeta, S>,
    legacy: jsonrpc_core::IoHandler,
) {
    use jsonrpc_core::RemoteProcedure;
    for (name, procedure) in legacy {
        match procedure {
            RemoteProcedure::Method(m) => {
                io.add_method_with_meta(&name, move |params, meta: RpcMeta| {
                    with_client(meta.client, || m.call(params, ()))
                });
            }
            RemoteProcedure::Notification(n) => {
                io.add_notification_with_meta(&name, move |params, meta: RpcMeta| {
                    with_client(meta.client, || n.execute(params, ()))
                });
            }
            RemoteProcedure::Alias(target) => io.add_alias(&name, &target),
        }
    }
}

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
