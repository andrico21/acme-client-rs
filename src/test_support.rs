//! Shared `#[cfg(test)]` fixtures.
//!
//! An inline HTTP/1.1 mock server, used by any test that needs a live endpoint
//! to point an [`crate::client::AcmeClient`] at. Extracted here so the ACME
//! protocol tests and the renewal-decision tests drive the same implementation
//! instead of maintaining two.
#![expect(
    clippy::missing_errors_doc,
    reason = "a test fails by panicking and has no published docs"
)]

use alloc::sync::Arc;
use anyhow::{Context as _, Result, anyhow, bail};
use core::str;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub(crate) struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct Route {
    pub method: &'static str,
    pub path_prefix: &'static str,
    pub status_line: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn build_response(route: &Route, nonce: &str) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut headers = String::new();
    headers.push_str(route.status_line);
    headers.push_str("\r\n");
    writeln!(headers, "Replay-Nonce: {nonce}\r").unwrap_or_default();
    headers.push_str("connection: close\r\n");
    for (name, value) in &route.extra_headers {
        writeln!(headers, "{name}: {value}\r").unwrap_or_default();
    }
    writeln!(headers, "content-length: {}\r", route.body.len()).unwrap_or_default();
    headers.push_str("\r\n");
    let mut out = headers.into_bytes();
    out.extend_from_slice(&route.body);
    out
}

/// Serve `routes` on `listener`, matching by method + path-prefix.
///
/// Several routes with the same method and prefix form a sequence: the first
/// request gets the first one, the next request the second, and so on. The
/// last one then repeats.
///
/// Returns the shared capture log so a test can assert on what was requested.
pub(crate) fn spawn_mock(
    listener: TcpListener,
    routes: Vec<Route>,
) -> Arc<Mutex<Vec<CapturedRequest>>> {
    let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);
    let shared_routes = Arc::new(routes);
    let nonce_counter = Arc::new(Mutex::new(0_u64));

    drop(tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let task_captured = Arc::clone(&captured_clone);
            let task_routes = Arc::clone(&shared_routes);
            let task_counter = Arc::clone(&nonce_counter);
            drop(tokio::spawn(async move {
                // Fire-and-forget: any I/O failure simply drops the
                // connection. The test will fail loudly via missing
                // captured requests if the mock can't talk.
                let _unused =
                    handle_connection(socket, &task_captured, &task_routes, &task_counter).await;
            }));
        }
    }));

    captured
}

// NOT cancel-safe: runs in a detached task that the runtime drops at test
// teardown, and a cancellation between recording the request and writing
// the response leaves the peer without a reply. Harmless here — the mock
// owns no state beyond the capture log, and an abandoned connection can
// only make an already-finished test's assertions fail loudly.
async fn handle_connection(
    mut socket: TcpStream,
    captured: &Mutex<Vec<CapturedRequest>>,
    routes: &[Route],
    nonce_counter: &Mutex<u64>,
) -> Result<()> {
    // Read until we have full headers (\r\n\r\n), then body by Content-Length.
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        let mut chunk = [0_u8; 1024];
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            bail!("client closed before headers");
        }
        buf.extend_from_slice(chunk.get(..n).ok_or_else(|| anyhow!("range"))?);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos.saturating_add(4);
        }
        if buf.len() > 64 * 1024 {
            bail!("headers too large");
        }
    };

    let header_slice = buf
        .get(..header_end.saturating_sub(4))
        .ok_or_else(|| anyhow!("header range"))?;
    let header_text = str::from_utf8(header_slice).context("headers not UTF-8")?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or_else(|| anyhow!("no request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }

    let body_slice = buf.get(header_end..).ok_or_else(|| anyhow!("body range"))?;
    let mut body = body_slice.to_vec();
    while body.len() < content_length {
        let mut chunk = [0_u8; 4096];
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(chunk.get(..n).ok_or_else(|| anyhow!("range"))?);
    }
    body.truncate(content_length);

    let first_match = routes.iter().find(|candidate| {
        candidate.method.eq_ignore_ascii_case(&method) && path.starts_with(candidate.path_prefix)
    });
    let earlier_hits = {
        let mut lock = captured.lock().map_err(|_guard| anyhow!("poisoned"))?;
        let earlier_hits = first_match.map_or(0, |candidate| {
            lock.iter()
                .filter(|seen| {
                    seen.method.eq_ignore_ascii_case(candidate.method)
                        && seen.path.starts_with(candidate.path_prefix)
                })
                .count()
        });
        lock.push(CapturedRequest {
            method: method.clone(),
            path: path.clone(),
            body: body.clone(),
        });
        earlier_hits
    };
    let sequence: Vec<&Route> = routes
        .iter()
        .filter(|candidate| {
            first_match.is_some_and(|first| {
                candidate.method == first.method && candidate.path_prefix == first.path_prefix
            })
        })
        .collect();
    let route = sequence
        .get(earlier_hits)
        .or_else(|| sequence.last())
        .copied();
    let response = match route {
        Some(candidate) => {
            let counter_value = {
                let mut ctr = nonce_counter.lock().map_err(|_guard| anyhow!("poisoned"))?;
                *ctr = ctr.saturating_add(1);
                *ctr
            };
            let nonce = format!("nonce-{counter_value:08}");
            build_response(candidate, &nonce)
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
        }
    };
    socket.write_all(&response).await?;
    socket.shutdown().await?;
    Ok(())
}

pub(crate) fn collect_captured(
    captured: &Mutex<Vec<CapturedRequest>>,
) -> Result<Vec<CapturedRequest>> {
    Ok(captured
        .lock()
        .map_err(|_guard| anyhow!("poisoned"))?
        .clone())
}

/// The log lines that a test produces on its own thread.
#[cfg(unix)]
#[derive(Clone, Default)]
pub(crate) struct CapturedLog(Arc<Mutex<Vec<u8>>>);

#[cfg(unix)]
impl CapturedLog {
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        let log = self.clone();
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || log.clone())
            .finish()
    }

    /// The logged lines that contain `needle`.
    pub(crate) fn lines_with(&self, needle: &str) -> Result<Vec<String>> {
        let bytes = self.0.lock().map_err(|_guard| anyhow!("poisoned"))?;
        Ok(str::from_utf8(&bytes)?
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect())
    }
}

#[cfg(unix)]
impl io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_guard| io::Error::other("poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write an executable hook script.
///
/// A child process writes it. If this process did, a test that forks at the
/// same moment could keep the file open, and running it would fail with
/// "Text file busy".
#[cfg(unix)]
pub(crate) fn write_hook(path: &Path, script: &str) -> Result<()> {
    let status = Command::new("sh")
        .args(["-c", r#"printf '%s' "$2" > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .arg(script)
        .status()?;
    anyhow::ensure!(status.success(), "could not write the hook: {status}");
    Ok(())
}
