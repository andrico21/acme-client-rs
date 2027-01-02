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

use crate::cli::Cli;
use alloc::sync::Arc;
use anyhow::{Context as _, Result, anyhow, bail};
use clap::{CommandFactory as _, FromArgMatches as _};
use core::str;
use std::ffi::OsString;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::sync::LazyLock;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
#[cfg(unix)]
use tracing::Dispatch;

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

/// Makes a response body from the requests seen so far, for the route with
/// this path prefix.
pub(crate) type Responder = (&'static str, fn(&[CapturedRequest]) -> Result<Vec<u8>>);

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
    spawn_mock_with(listener, routes, None)
}

/// [`spawn_mock`], with one route whose body depends on earlier requests.
pub(crate) fn spawn_mock_with(
    listener: TcpListener,
    routes: Vec<Route>,
    responder: Option<Responder>,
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
                let _unused = handle_connection(
                    socket,
                    &task_captured,
                    &task_routes,
                    &task_counter,
                    responder,
                )
                .await;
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
    responder: Option<Responder>,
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
    let response = answer(
        captured,
        routes,
        nonce_counter,
        responder,
        first_match,
        earlier_hits,
    )?;
    socket.write_all(&response).await?;
    socket.shutdown().await?;
    Ok(())
}

/// The response to a request that matches `first_match`, after `earlier_hits`
/// requests to the same route.
fn answer(
    captured: &Mutex<Vec<CapturedRequest>>,
    routes: &[Route],
    nonce_counter: &Mutex<u64>,
    responder: Option<Responder>,
    first_match: Option<&Route>,
    earlier_hits: usize,
) -> Result<Vec<u8>> {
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
    Ok(match route {
        Some(candidate) => {
            let counter_value = {
                let mut ctr = nonce_counter.lock().map_err(|_guard| anyhow!("poisoned"))?;
                *ctr = ctr.saturating_add(1);
                *ctr
            };
            let nonce = format!("nonce-{counter_value:08}");
            match responder {
                Some((prefix, respond)) if prefix == candidate.path_prefix => {
                    let mut answer = candidate.clone();
                    answer.body = respond(&collect_captured(captured)?)?;
                    build_response(&answer, &nonce)
                }
                _ => build_response(candidate, &nonce),
            }
        }
        None => {
            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
        }
    })
}

pub(crate) fn collect_captured(
    captured: &Mutex<Vec<CapturedRequest>>,
) -> Result<Vec<CapturedRequest>> {
    Ok(captured
        .lock()
        .map_err(|_guard| anyhow!("poisoned"))?
        .clone())
}

/// A subscriber that is never the default one, so it receives nothing.
///
/// `tracing` caches for each log line whether anyone wants it. While only one
/// subscriber exists, the thread that reaches the line first decides, and a
/// test thread without a subscriber switches the line off for every thread.
/// With a second subscriber alive, `tracing` asks all of them instead.
#[cfg(unix)]
static SECOND_SUBSCRIBER: LazyLock<Dispatch> =
    LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));

/// The log lines that a test produces on its own thread.
#[cfg(unix)]
#[derive(Clone, Default)]
pub(crate) struct CapturedLog(Arc<Mutex<Vec<u8>>>);

#[cfg(unix)]
impl CapturedLog {
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        let _: &Dispatch = LazyLock::force(&SECOND_SUBSCRIBER);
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

/// A temporary directory that the hook checks accept, whatever the umask is.
pub(crate) fn hook_dir() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt as _;
        set_permissions(dir.path(), Permissions::from_mode(0o755))?;
    }
    Ok(dir)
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

/// Parse a command line like the binary does, but ignore `ACME_*`
/// environment variables, so the caller's shell cannot change a test.
///
/// # Errors
///
/// Fails like `Cli::try_parse_from`.
pub(crate) fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    /// Remove the environment variable from every argument, recursively.
    fn strip(command: clap::Command) -> clap::Command {
        command
            .mut_args(|arg| arg.env(None::<&'static str>))
            .mut_subcommands(strip)
    }
    let matches = strip(Cli::command()).try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}
