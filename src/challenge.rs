//! ACME challenge handlers for HTTP-01, DNS-01, and TLS-ALPN-01.
//!
//! Each sub-module computes the required proof material per RFC 8555 §8.

mod key_auth;

pub(crate) use key_auth::key_authorization;

pub(crate) mod http01;

pub(crate) mod dns01;

pub(crate) mod dns_persist01;

pub(crate) mod tlsalpn01;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(clippy::expect_used, reason = "a test fails by panicking")]

    use crate::types::DnsName;
    use core::time::Duration;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio::net::TcpStream;
    use tokio::time::sleep;
    use tokio::time::timeout;

    #[cfg(target_os = "linux")]
    #[test]
    fn challenge_file_is_refused_in_system_locations() -> anyhow::Result<()> {
        use crate::types::ChallengeToken;
        use std::os::unix::fs::symlink;
        // The directory is fine, but `.well-known` leads to a system location.
        let tmp = tempfile::tempdir()?;
        symlink("/proc", tmp.path().join(".well-known"))?;
        let token = ChallengeToken::try_from("token".to_owned())?;
        let file = super::http01::challenge_file_path(tmp.path(), &token);
        let err = super::http01::write_challenge_file_blocking(&file, "x")
            .expect_err("the challenge file must be refused");
        assert!(
            format!("{err:#}").contains("refusing to write to"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn dns01_record_name_strips_wildcard_prefix() -> anyhow::Result<()> {
        let wildcard = DnsName::parse("*.example.com")?;
        let bare = DnsName::parse("example.com")?;
        assert_eq!(
            super::dns01::record_name(&wildcard)?.as_str(),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            super::dns01::record_name(&bare)?.as_str(),
            "_acme-challenge.example.com"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_record_name_strips_wildcard_prefix() -> anyhow::Result<()> {
        let wildcard = DnsName::parse("*.example.com")?;
        let bare = DnsName::parse("example.com")?;
        assert_eq!(
            super::dns_persist01::record_name(&wildcard)?.as_str(),
            "_validation-persist.example.com"
        );
        assert_eq!(
            super::dns_persist01::record_name(&bare)?.as_str(),
            "_validation-persist.example.com"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_txt_value_happy_path() -> anyhow::Result<()> {
        let value = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/123",
            Some("wildcard"),
            Some(1_700_000_000),
        )?;
        assert_eq!(
            value,
            "letsencrypt.org; accounturi=https://acme.example/acct/123; \
             policy=wildcard; persistUntil=1700000000"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_txt_value_rejects_issuer_injection() {
        let err = super::dns_persist01::txt_record_value(
            "evil.com; rogue=x",
            "https://acme.example/acct/1",
            None,
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_rejects_uri_injection() {
        let err = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/1;rogue",
            None,
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_rejects_policy_injection() {
        let err = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/1",
            Some("wildcard; rogue=x"),
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_lowercases_issuer() -> anyhow::Result<()> {
        let value = super::dns_persist01::txt_record_value(
            "LetsEncrypt.ORG",
            "https://acme.example/acct/1",
            None,
            None,
        )?;
        assert!(value.starts_with("letsencrypt.org; "));
        Ok(())
    }

    #[test]
    fn l7_print_instructions_bounds_and_validates_issuers() {
        let domain = DnsName::parse("example.com").expect("domain");
        let uri = "https://acme.example/acct/1";
        assert!(super::dns_persist01::print_instructions(&domain, &[], uri, None, None).is_err());
        let too_many: Vec<String> = (0_i32..11_i32)
            .map(|i| format!("ca{i}.example.org"))
            .collect();
        assert!(
            super::dns_persist01::print_instructions(&domain, &too_many, uri, None, None).is_err()
        );
        let bad = vec!["ca.example.org".to_owned(), "bad issuer".to_owned()];
        assert!(super::dns_persist01::print_instructions(&domain, &bad, uri, None, None).is_err());
        let ok = vec!["ca.example.org".to_owned()];
        assert!(
            super::dns_persist01::print_instructions(&domain, &ok, uri, None, None).is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn i4_tlsalpn_constants_render_the_documented_values() {
        use super::tlsalpn01::{ACME_IDENTIFIER_OID, ACME_TLS_ALPN_PROTOCOL};

        assert_eq!(
            String::from_utf8_lossy(ACME_TLS_ALPN_PROTOCOL),
            "acme-tls/1",
            "RFC 8737 \u{a7}3 ALPN protocol id"
        );
        let oid = ACME_IDENTIFIER_OID
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(oid, "1.3.6.1.5.5.7.1.31", "acmeIdentifier extension OID");
    }

    async fn http01_roundtrip(request: &str) -> anyhow::Result<String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(request.as_bytes()).await?;
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        server.await?;
        Ok(resp)
    }

    const EXPECTED_SECURITY_HEADERS: &[&str] = &[
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: deny",
        "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
        "Referrer-Policy: no-referrer",
        "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), microphone=()",
        "Cross-Origin-Resource-Policy: same-origin",
        "X-Permitted-Cross-Domain-Policies: none",
        "X-DNS-Prefetch-Control: off",
        "Cache-Control: no-store, max-age=0",
    ];

    fn assert_security_headers(resp: &str) {
        for header in EXPECTED_SECURITY_HEADERS {
            assert!(resp.contains(header), "missing {header:?} in: {resp}");
        }
        assert!(
            !resp.contains("Server:"),
            "fingerprint header leaked: {resp}"
        );
        assert!(
            !resp.contains("Strict-Transport-Security"),
            "HSTS is meaningless over plaintext and must not be sent: {resp}"
        );
    }

    #[tokio::test]
    async fn w10_http01_200_response_carries_security_headers() -> anyhow::Result<()> {
        let resp =
            http01_roundtrip("GET /.well-known/acme-challenge/token HTTP/1.1\r\n\r\n").await?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert_security_headers(&resp);
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    #[tokio::test]
    async fn w10_http01_404_response_carries_security_headers() -> anyhow::Result<()> {
        let resp = http01_roundtrip("GET /other HTTP/1.1\r\n\r\n").await?;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp}");
        assert_security_headers(&resp);
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked on 404: {resp}"
        );
        Ok(())
    }

    // ── W0 / issue #54: request-line framing ────────────────────────────
    //
    // `http01_roundtrip` above writes the whole request in one `write_all`,
    // so on loopback it always lands in a single TCP segment and can never
    // exercise a split read. These tests drive the request as distinct
    // `write` calls, which is the only way to reach the framing path.

    /// Drive `serve_one_connection` over loopback, writing `chunks` as
    /// separate `write` calls so they arrive as distinct reads.
    ///
    /// Write errors propagate deliberately: answering (and shutting down)
    /// before the peer finished sending is the exact defect these tests
    /// guard, and it surfaces to the client as `BrokenPipe`.
    async fn http01_chunked_roundtrip(chunks: &[&str], gap: Duration) -> anyhow::Result<String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        for chunk in chunks {
            client.write_all(chunk.as_bytes()).await?;
            client.flush().await?;
            if !gap.is_zero() {
                sleep(gap).await;
            }
        }
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        server.await?;
        Ok(resp)
    }

    const VALID_REQUEST: &str = "GET /.well-known/acme-challenge/token HTTP/1.1\r\n\r\n";

    // A request line split across two TCP segments must still be served.
    // Before the framing fix this answered 404 — a single `read()` saw only
    // `GET /.well-kno` and treated that prefix as the complete request,
    // failing an otherwise-valid CA validation probe.
    #[tokio::test]
    async fn w0_serves_request_line_split_across_segments() -> anyhow::Result<()> {
        let resp = http01_chunked_roundtrip(
            &["GET /.well-kno", "wn/acme-challenge/token HTTP/1.1\r\n\r\n"],
            Duration::from_millis(50),
        )
        .await?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "split request line must still be served, got: {resp}"
        );
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // The degenerate case of the above: one byte per segment. Before the fix
    // the server answered 404 after the very first byte and called
    // shutdown(), so the client's remaining writes hit a closed socket and
    // failed with BrokenPipe.
    #[tokio::test]
    async fn w0_serves_byte_at_a_time_request() -> anyhow::Result<()> {
        let chunks: Vec<String> = VALID_REQUEST
            .chars()
            .map(|symbol| symbol.to_string())
            .collect();
        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let resp = http01_chunked_roundtrip(&refs, Duration::from_millis(1)).await?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "byte-at-a-time request must still be served, got: {resp}"
        );
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // Non-regression: headers arriving in a later segment were always fine
    // (the request line was already complete in segment one), and must stay
    // fine — the fix must not start waiting for end-of-headers.
    #[tokio::test]
    async fn w0_still_serves_when_headers_arrive_late() -> anyhow::Result<()> {
        let resp = http01_chunked_roundtrip(
            &[
                "GET /.well-known/acme-challenge/token HTTP/1.1\r\n",
                "Host: example.com\r\n\r\n",
            ],
            Duration::from_millis(50),
        )
        .await?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // Only the request line is matched, so a request terminated by a single
    // CRLF with no trailing blank line must be answered promptly rather than
    // stalling until the read deadline. This pins the stop-at-CRLF choice:
    // waiting for end-of-headers (CRLFCRLF) would hang here for 5s.
    #[tokio::test]
    async fn w0_serves_bare_request_line_without_trailing_blank_line() -> anyhow::Result<()> {
        let started = Instant::now();
        let resp = http01_chunked_roundtrip(
            &["GET /.well-known/acme-challenge/token HTTP/1.1\r\n"],
            Duration::ZERO,
        )
        .await?;
        let elapsed = started.elapsed();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(
            elapsed < Duration::from_secs(4),
            "bare request line must not stall waiting for end-of-headers, took {elapsed:?}"
        );
        Ok(())
    }

    // An oversized request line must stay bounded by the fixed read buffer
    // and fail closed, never allocating without limit and never serving the
    // key authorization.
    #[tokio::test]
    async fn w0_rejects_oversized_request_line() -> anyhow::Result<()> {
        let huge = "A".repeat(100_000);
        let resp =
            http01_chunked_roundtrip(&[&format!("GET /{huge} HTTP/1.1\r\n\r\n")], Duration::ZERO)
                .await?;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp}");
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked to an oversized request: {resp}"
        );
        Ok(())
    }

    // A peer that connects and immediately closes must be answered at once,
    // not held until the read deadline.
    #[tokio::test]
    async fn w0_handles_immediate_eof_without_stalling() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.shutdown().await?;
        let started = Instant::now();
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        let elapsed = started.elapsed();
        server.await?;
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked to a peer that sent nothing: {resp}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "immediate EOF must not wait for the read deadline, took {elapsed:?}"
        );
        Ok(())
    }

    // THE TRAP GUARD. Reading in a loop is only safe because one deadline
    // wraps the whole loop. The peer here dribbles a byte every 2s without
    // ever terminating the request line. Under the correct whole-loop
    // deadline the server closes at ~5s. Were the deadline moved inside the
    // loop (per-read), every dribbled byte would reset a fresh 5s window and
    // the connection — plus its semaphore permit — would be held forever,
    // which is precisely the slowloris this bound exists to prevent.
    // Deliberately real-time: virtual time (`start_paused`) needs tokio's
    // `test-util` feature and is unreliable mixed with real socket I/O.
    #[tokio::test]
    async fn w0_slowloris_is_bounded_by_the_read_deadline() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(b"GET /.well-kno").await?;
        client.flush().await?;

        let (mut rx, mut tx) = client.into_split();
        let dribbler = tokio::spawn(async move {
            // Interval deliberately under the 5s deadline so a per-read
            // timeout would keep resetting and never fire.
            for _ in 0..10_u8 {
                sleep(Duration::from_secs(2)).await;
                if tx.write_all(b"w").await.is_err() {
                    break;
                }
            }
        });

        let mut resp = String::new();
        let started = Instant::now();
        let read = timeout(Duration::from_secs(20), rx.read_to_string(&mut resp)).await;
        let elapsed = started.elapsed();
        dribbler.abort();

        assert!(
            read.is_ok(),
            "server held a dribbling connection past 20s \u{2014} the read deadline \
             is not bounding the whole loop (moved inside it?)"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "stalled connection released only after {elapsed:?}; the deadline \
             should bound the entire request-line read"
        );
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth served to an incomplete request: {resp}"
        );
        server.await?;
        Ok(())
    }

    // Semaphore permits must be released after every connection, or the
    // listener wedges once the cap is reached. Drives far more sequential
    // connections than the 256-permit cap through the real accept loop.
    #[tokio::test]
    async fn w0_releases_permits_across_more_connections_than_the_cap() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let accept_loop = tokio::spawn(super::http01::run_accept_loop(
            listener,
            "token.thumbprint".to_owned(),
            "/.well-known/acme-challenge/token".to_owned(),
        ));

        let mut served = 0_u32;
        for _ in 0_i32..300_i32 {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(VALID_REQUEST.as_bytes()).await?;
            let mut resp = String::new();
            let _: usize = client.read_to_string(&mut resp).await?;
            if resp.contains("token.thumbprint") {
                served = served.saturating_add(1);
            }
        }
        accept_loop.abort();
        assert_eq!(
            served, 300,
            "permits leaked: only {served}/300 connections past the 256 cap were served"
        );
        Ok(())
    }
}
