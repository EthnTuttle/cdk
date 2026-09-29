//! Request guard for the node management web server.
//!
//! The dashboard and the JSON `/api/*` routes can move funds (on-chain send,
//! channel open and force-close) and carry no credentials. Binding to loopback
//! keeps remote hosts out, but a web page open in a browser on the same machine
//! can still reach the server:
//!
//! - DNS rebinding points an attacker hostname at 127.0.0.1. The browser then
//!   treats the server as same-origin with the attacker page, so the page can
//!   read the dashboard (and its CSRF token) and send JSON. The `Host` header
//!   still carries the attacker hostname, so we only accept loopback names.
//! - A cross-site page can send simple requests without rebinding. Browsers
//!   attach `Origin` to those, so we reject any `Origin` that is not this
//!   server itself.
//! - Mutating `/api/*` requests must be `application/json`. That is not a
//!   CORS-safelisted content type, so a cross-site page cannot send one without
//!   a preflight, which this server never approves.
//!
//! Non-browser clients (the GUI via reqwest, curl, an SSH `-L` forward to
//! `127.0.0.1:<local port>`) send a loopback `Host` and no `Origin`, so they
//! are unaffected. Any port is accepted in `Host` because an SSH forward
//! usually listens on a different local port than the server.
//!
//! This does not authenticate local processes: anything that can open a TCP
//! connection to the loopback port can use the API, as before. There is no
//! per-process API token yet: the ehash GUI reaches this server on the mint
//! host itself or through an SSH forward, and in the SSH case it does not know
//! the remote storage directory, so it has no clean way to read a token file.
//! A token file readable by the operator's user would also be readable by any
//! process running as that user, which is the main local caller left.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, HOST, ORIGIN};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Which `Host` values the server accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPolicy {
    /// Only `localhost` and loopback IP literals. Used when the server is bound
    /// to a loopback address.
    Loopback,
    /// `localhost` and any IP literal, but no other hostname. Used when the
    /// server is bound to a non-loopback address (for example `0.0.0.0` for LAN
    /// access): clients reach it by IP, and DNS rebinding always needs a name.
    IpLiteral,
}

impl HostPolicy {
    /// The policy for a server bound to `addr`.
    pub fn for_bind_addr(addr: SocketAddr) -> Self {
        if addr.ip().is_loopback() {
            Self::Loopback
        } else {
            Self::IpLiteral
        }
    }

    fn allows(self, host: &str) -> bool {
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        let literal = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        match literal.parse::<IpAddr>() {
            Ok(ip) => match self {
                Self::Loopback => ip.is_loopback(),
                Self::IpLiteral => true,
            },
            Err(_) => false,
        }
    }
}

/// Reject requests that a browser page could have forged. See the module docs.
pub async fn guard_request(
    State(policy): State<HostPolicy>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(rejection) = check(policy, request.method(), request.uri(), request.headers()) {
        tracing::warn!(
            method = %request.method(),
            path = request.uri().path(),
            reason = rejection.1,
            "Rejected node web request"
        );
        return rejection.into_response();
    }
    next.run(request).await
}

type Rejection = (StatusCode, &'static str);

fn check(
    policy: HostPolicy,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<(), Rejection> {
    // HTTP/1.1 carries the authority in Host; HTTP/2 may carry it only in the
    // request URI (:authority).
    let authority = match headers.get(HOST) {
        Some(value) => value
            .to_str()
            .ok()
            .and_then(|v| v.parse::<Authority>().ok())
            .ok_or((StatusCode::BAD_REQUEST, "invalid Host header"))?,
        None => uri
            .authority()
            .cloned()
            .ok_or((StatusCode::BAD_REQUEST, "missing Host header"))?,
    };
    if !policy.allows(authority.host()) {
        return Err((StatusCode::FORBIDDEN, "Host is not allowed"));
    }

    if let Some(origin) = headers.get(ORIGIN) {
        let same_origin = origin
            .to_str()
            .ok()
            .and_then(|o| {
                o.strip_prefix("http://")
                    .or_else(|| o.strip_prefix("https://"))
            })
            .is_some_and(|o| o.eq_ignore_ascii_case(authority.as_str()));
        if !same_origin {
            return Err((StatusCode::FORBIDDEN, "cross-origin request"));
        }
    }

    let safe_method = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let is_api = uri.path() == "/api" || uri.path().starts_with("/api/");
    if is_api && !safe_method && !is_json(headers) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "API requests must be application/json",
        ));
    }

    Ok(())
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::{get, post};
    use axum::{middleware, Router};
    use tower::ServiceExt;

    use super::{guard_request, HostPolicy};

    fn app(policy: HostPolicy) -> Router {
        Router::new()
            .route("/api/status", get(|| async { "ok" }))
            .route("/api/wallet/send", post(|| async { "sent" }))
            .route("/onchain/send", post(|| async { "form" }))
            .layer(middleware::from_fn_with_state(policy, guard_request))
    }

    async fn status(policy: HostPolicy, request: Request<Body>) -> StatusCode {
        app(policy)
            .oneshot(request)
            .await
            .expect("test service should respond")
            .status()
    }

    fn send(host: &str) -> axum::http::request::Builder {
        Request::post("/api/wallet/send")
            .header("host", host)
            .header("content-type", "application/json")
    }

    #[tokio::test]
    async fn loopback_hosts_are_accepted_on_any_port() {
        for host in [
            "127.0.0.1:8091",
            "127.0.0.1:18094",
            "127.0.0.2:8091",
            "localhost:8091",
            "LOCALHOST",
            "[::1]:8091",
        ] {
            let request = send(host).body(Body::from("{}")).unwrap();
            assert_eq!(
                status(HostPolicy::Loopback, request).await,
                StatusCode::OK,
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn rebinding_and_non_loopback_hosts_are_rejected() {
        for host in [
            "attacker.example:8091",
            "localhost.attacker.example:8091",
            "127.0.0.1.nip.io:8091",
            "192.168.1.10:8091",
            "[::ffff:127.0.0.1]:8091",
        ] {
            let request = send(host).body(Body::from("{}")).unwrap();
            assert_eq!(
                status(HostPolicy::Loopback, request).await,
                StatusCode::FORBIDDEN,
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn missing_or_invalid_host_is_rejected() {
        let request = Request::post("/api/wallet/send")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            status(HostPolicy::Loopback, request).await,
            StatusCode::BAD_REQUEST
        );

        let request = send("bad host").body(Body::from("{}")).unwrap();
        assert_eq!(
            status(HostPolicy::Loopback, request).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn uri_authority_is_used_without_host_header() {
        let request = Request::get("http://127.0.0.1:8091/api/status")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(HostPolicy::Loopback, request).await, StatusCode::OK);

        let request = Request::get("http://attacker.example/api/status")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status(HostPolicy::Loopback, request).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn ip_literal_policy_allows_ips_but_not_names() {
        let request = send("192.168.1.10:8091").body(Body::from("{}")).unwrap();
        assert_eq!(status(HostPolicy::IpLiteral, request).await, StatusCode::OK);

        let request = send("mint.attacker.example:8091")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            status(HostPolicy::IpLiteral, request).await,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn policy_follows_bind_address() {
        assert_eq!(
            HostPolicy::for_bind_addr("127.0.0.1:8091".parse().unwrap()),
            HostPolicy::Loopback
        );
        assert_eq!(
            HostPolicy::for_bind_addr("[::1]:8091".parse().unwrap()),
            HostPolicy::Loopback
        );
        assert_eq!(
            HostPolicy::for_bind_addr("0.0.0.0:8091".parse().unwrap()),
            HostPolicy::IpLiteral
        );
    }

    #[tokio::test]
    async fn same_origin_is_accepted() {
        for origin in ["http://127.0.0.1:8091", "https://127.0.0.1:8091"] {
            let request = send("127.0.0.1:8091")
                .header("origin", origin)
                .body(Body::from("{}"))
                .unwrap();
            assert_eq!(
                status(HostPolicy::Loopback, request).await,
                StatusCode::OK,
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn foreign_origin_is_rejected() {
        for origin in [
            "https://attacker.example",
            "http://127.0.0.1:3000",
            "http://localhost:8091",
            "null",
            "http://127.0.0.1:8091.attacker.example",
        ] {
            let request = send("127.0.0.1:8091")
                .header("origin", origin)
                .body(Body::from("{}"))
                .unwrap();
            assert_eq!(
                status(HostPolicy::Loopback, request).await,
                StatusCode::FORBIDDEN,
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn foreign_origin_is_rejected_on_get() {
        let request = Request::get("/api/status")
            .header("host", "127.0.0.1:8091")
            .header("origin", "https://attacker.example")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status(HostPolicy::Loopback, request).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn api_post_requires_json_content_type() {
        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
        ] {
            let mut builder = Request::post("/api/wallet/send").header("host", "127.0.0.1:8091");
            if let Some(ct) = content_type {
                builder = builder.header("content-type", ct);
            }
            let request = builder.body(Body::from("{}")).unwrap();
            assert_eq!(
                status(HostPolicy::Loopback, request).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?}"
            );
        }

        let request = Request::post("/api/wallet/send")
            .header("host", "127.0.0.1:8091")
            .header("content-type", "Application/JSON; charset=utf-8")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(status(HostPolicy::Loopback, request).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn api_get_and_dashboard_forms_do_not_need_json() {
        let request = Request::get("/api/status")
            .header("host", "127.0.0.1:8091")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(HostPolicy::Loopback, request).await, StatusCode::OK);

        let request = Request::post("/onchain/send")
            .header("host", "127.0.0.1:8091")
            .header("origin", "http://127.0.0.1:8091")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("a=b"))
            .unwrap();
        assert_eq!(status(HostPolicy::Loopback, request).await, StatusCode::OK);
    }
}
