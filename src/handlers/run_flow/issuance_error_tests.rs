//! Errors after the CSR was sent: the CA may have issued the certificate, so the
//! new private key must not be lost.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]

use core::time::Duration;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::time;
use tracing::subscriber;

use super::flow_tests::{Flow, error_of, json_route, new_pair};
use crate::cleanup::CleanupRegistry;
use crate::public_key;
use crate::test_support::{CapturedLog, Route};

const OK: &str = "HTTP/1.1 200 OK";

/// The CA answers a POST to `path` with this text.
fn text(path: &'static str, status_line: &'static str, body: &str) -> Route {
    Route {
        method: "POST",
        path_prefix: path,
        status_line,
        extra_headers: vec![],
        body: body.as_bytes().to_vec(),
    }
}

/// The CA answers a POST to `path` with an ACME problem document.
fn problem(path: &'static str, status_line: &'static str, kind: &str) -> Route {
    let body = serde_json::json!({
        "type": format!("urn:ietf:params:acme:error:{kind}"),
        "detail": "refused by the mock CA",
    });
    json_route("POST", path, status_line, None, &body)
}

/// The CA answers a POST to `path` with the order in the state `status`.
fn order(path: &'static str, status: &str) -> Route {
    let body = serde_json::json!({
        "status": status,
        "identifiers": [{ "type": "dns", "value": "example.com" }],
        "authorizations": ["BASE/authz/1"],
        "finalize": "BASE/finalize/1",
    });
    json_route("POST", path, OK, None, &body)
}

/// All files with a temporary name.
fn temp_files(flow: &Flow) -> Result<Vec<PathBuf>> {
    let names = flow.file_names()?;
    let temp = names.iter().filter(|name| name.starts_with(".acme-tmp."));
    Ok(temp.map(|name| flow.path(name)).collect())
}

/// The only file with a temporary name is the key of the last CSR.
fn kept_key(flow: &Flow) -> Result<PathBuf> {
    let files = temp_files(flow)?;
    let [path] = files.as_slice() else {
        anyhow::bail!("one file expected: {files:?}");
    };
    let sent = flow.payloads("/finalize/1")?;
    let csr = sent
        .last()
        .and_then(|payload| payload["csr"].as_str())
        .context("a CSR was sent")?;
    let key = public_key::of_private_key(&fs::read_to_string(path)?, None)?;
    let csr_key = public_key::of_csr(&URL_SAFE_NO_PAD.decode(csr)?)?;
    assert_eq!(key, csr_key, "the key of the CSR");
    Ok(path.clone())
}

/// The text tells how to finish with the private key at `key`.
fn assert_explains(text: &str, flow: &Flow, key: &Path) {
    let order_url = flow.url("/order/1");
    let key_name = key.display().to_string();
    for part in [
        key_name.as_str(),
        &order_url,
        " poll-order ",
        " download-cert ",
    ] {
        assert!(text.contains(part), "{part} is missing in: {text}");
    }
}

/// Answers after which nobody knows whether there is a certificate.
fn unclear_answers() -> Result<Vec<(&'static str, Vec<Route>)>> {
    const FORBIDDEN: &str = "HTTP/1.1 403 Forbidden";
    const BROKEN: &str = "HTTP/1.1 500 Internal Server Error";
    const BUSY: &str = "HTTP/1.1 503 Service Unavailable";
    let finalize = "/finalize/1";
    let processing = || order(finalize, "processing");
    Ok(vec![
        ("no answer to the CSR", vec![text(finalize, "", "")]),
        (
            "server error",
            vec![problem(finalize, BROKEN, "serverInternal")],
        ),
        (
            "error of a proxy",
            vec![text(finalize, FORBIDDEN, "<html>")],
        ),
        (
            "unknown problem",
            vec![problem(finalize, FORBIDDEN, "somethingNew")],
        ),
        (
            "server error with the wrong status",
            vec![problem(finalize, FORBIDDEN, "serverInternal")],
        ),
        ("no JSON", vec![text(finalize, OK, "<html>")]),
        (
            "poll error",
            vec![processing(), text("/order/1", BROKEN, "<html>")],
        ),
        (
            "poll refused",
            vec![processing(), problem("/order/1", FORBIDDEN, "unauthorized")],
        ),
        ("no certificate URL", vec![order(finalize, "valid")]),
        ("download error", vec![text("/cert/1", BUSY, "")]),
        ("download refused", vec![text("/cert/1", FORBIDDEN, "")]),
        ("no certificate", vec![text("/cert/1", OK, "<html>")]),
        (
            "certificate for another key",
            vec![text("/cert/1", OK, &new_pair()?.0)],
        ),
    ])
}

#[tokio::test]
async fn new_key_is_kept_if_there_may_be_a_certificate() -> Result<()> {
    for (name, routes) in unclear_answers()? {
        let flow = Flow::with_routes(routes).await?;
        let (old_cert, old_key) = flow.write_old_pair()?;
        let err = error_of(flow.run(&[]).await);
        let kept = kept_key(&flow).with_context(|| format!("{name}: {err}"))?;
        assert_explains(&err, &flow, &kept);
        assert!(err.contains("mv '"), "{name}: {err}");
        assert_eq!(flow.read("cert.pem")?, old_cert, "{name}");
        assert_eq!(flow.read("key.pem")?, old_key, "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn new_key_is_deleted_if_there_is_certainly_no_certificate() -> Result<()> {
    let bad = "HTTP/1.1 400 Bad Request";
    let answers = [
        vec![problem("/finalize/1", bad, "badCSR")],
        vec![problem(
            "/finalize/1",
            "HTTP/1.1 403 Forbidden",
            "orderNotReady",
        )],
        vec![problem(
            "/finalize/1",
            "HTTP/1.1 429 Too Many Requests",
            "rateLimited",
        )],
        vec![order("/finalize/1", "invalid")],
        vec![
            order("/finalize/1", "processing"),
            order("/order/1", "invalid"),
        ],
    ];
    for routes in answers {
        let flow = Flow::with_routes(routes).await?;
        let err = error_of(flow.run(&[]).await);
        assert_eq!(flow.payloads("/finalize/1")?.len(), 1, "sent: {err}");
        assert_eq!(temp_files(&flow)?, Vec::<PathBuf>::new(), "{err}");
        assert!(!err.contains("poll-order"), "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn new_key_is_deleted_if_the_csr_cannot_be_sent() -> Result<()> {
    let body = serde_json::json!({
        "status": "ready",
        "identifiers": [{ "type": "dns", "value": "example.com" }],
        "authorizations": ["BASE/authz/1"],
        "finalize": "https://user:password@example.com/finalize/1",
    });
    let location = Some("https://example.com/order/1".to_owned());
    let created = "HTTP/1.1 201 Created";
    let route = json_route("POST", "/new-order", created, location, &body);
    let flow = Flow::with_routes(vec![route]).await?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("not allowed"), "{err}");
    assert!(!err.contains("poll-order"), "{err}");
    assert_eq!(temp_files(&flow)?, Vec::<PathBuf>::new());
    Ok(())
}

/// Wait until the client has asked for the order after it sent the CSR.
async fn wait_for_poll(flow: &Flow) -> Result<()> {
    for _ in 0_u32..600 {
        if flow
            .requested_paths()?
            .iter()
            .any(|path| path == "/order/1")
        {
            // Let the client read the answer.
            time::sleep(Duration::from_millis(200)).await;
            return Ok(());
        }
        time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("the client did not poll the order")
}

/// The CA never finishes.
async fn slow_ca() -> Result<Flow> {
    let routes = ["/finalize/1", "/order/1"].map(|path| order(path, "processing"));
    Flow::with_routes(routes.into()).await
}

#[tokio::test]
async fn new_key_is_kept_after_a_timeout() -> Result<()> {
    let flow = slow_ca().await?;
    let (result, waited) = tokio::join!(flow.run(&[]), async {
        wait_for_poll(&flow).await?;
        time::pause();
        time::advance(Duration::from_secs(601)).await;
        time::resume();
        Ok::<_, anyhow::Error>(())
    });
    waited?;
    let err = error_of(result);
    assert!(err.contains("within 600s"), "{err}");
    assert_explains(&err, &flow, &kept_key(&flow)?);
    Ok(())
}

/// Stop waiting for the CA, and run what Ctrl-C runs. Returns the log.
async fn interrupt(flow: &Flow, extra: &[&str]) -> Result<String> {
    let registry = CleanupRegistry::new();
    let (cert, key) = (flow.path("cert.pem"), flow.path("key.pem"));
    let log = CapturedLog::default();
    tokio::select! {
        result = flow.run_with(&registry, &cert, &key, extra) => {
            anyhow::bail!("the run must wait: {result:?}");
        }
        waited = wait_for_poll(flow) => {
            waited?;
            let _guard = subscriber::set_default(log.subscriber());
            registry.run_all_sync(false);
        }
    }
    Ok(log.lines_with("")?.join("\n"))
}

#[tokio::test]
async fn new_key_is_kept_after_ctrl_c() -> Result<()> {
    let flow = slow_ca().await?;
    let log = interrupt(&flow, &[]).await?;
    assert_explains(&log, &flow, &kept_key(&flow)?);
    Ok(())
}

/// SIGTERM and SIGKILL leave the file as it is while the CA works.
#[tokio::test]
async fn waiting_key_is_encrypted_if_there_is_a_password() -> Result<()> {
    let password_dir = tempfile::tempdir()?;
    let password_file = password_dir.path().join("password");
    fs::write(&password_file, "hunter2\n")?;
    let password_arg = password_file.display().to_string();
    for option in [
        ["--key-password", "hunter2"],
        ["--key-password-file", &password_arg],
    ] {
        let flow = slow_ca().await?;
        let log = interrupt(&flow, &option).await?;
        let files = temp_files(&flow)?;
        let [path] = files.as_slice() else {
            anyhow::bail!("one file expected: {files:?}, {log}");
        };
        let content = fs::read_to_string(path)?;
        assert!(content.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assert!(!content.contains("BEGIN PRIVATE KEY"));
        let _key = public_key::of_private_key(&content, Some("hunter2"))?;
    }
    Ok(())
}

/// `--reuse-key` with the file at `--key-output`: there is no new key.
#[tokio::test]
async fn error_with_a_reused_key_does_not_recommend_to_delete_it() -> Result<()> {
    let routes = vec![text("/cert/1", "HTTP/1.1 503 Service Unavailable", "")];
    let flow = Flow::with_routes(routes).await?;
    let (_, key) = flow.write_old_pair()?;
    let key_path = flow.path("key.pem");
    let key_arg = key_path.display().to_string();
    let err = error_of(flow.run(&["--reuse-key", &key_arg]).await);
    assert_explains(&err, &flow, &key_path);
    assert!(!err.contains("delete the private key"), "{err}");
    assert!(!err.contains("mv "), "{err}");
    assert_eq!(flow.read("key.pem")?, key);
    assert_eq!(temp_files(&flow)?, Vec::<PathBuf>::new());
    Ok(())
}
