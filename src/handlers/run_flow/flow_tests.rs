//! Whole `run` flows against the in-process mock CA.
//!
//! Unless a test asks for another state, the mock's authorization is already
//! valid, so no challenge is served. The mock issues a certificate for the key
//! in the client's CSR.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]
#![expect(clippy::expect_used, reason = "a test fails by panicking")]

use crate::cleanup::CleanupRegistry;
use crate::jws::AccountKey;
use crate::jws::KeyAlgorithm;
use crate::types::ChallengeType;
use alloc::sync::Arc;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::net::TcpListener;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::finalize::{Issued, recovery_command};
use super::key_file::KeyFile;
use super::save::{persist_pair, stage_key};
use super::{RunContext, cmd_run, run_lock};
use crate::cli::{Cli, Commands};
use crate::public_key::first_certificate;
use crate::run_dispatch::handle_simple_command;
#[cfg(unix)]
use crate::test_support::{CapturedLog, write_hook};
use crate::test_support::{CapturedRequest, Route, collect_captured, hook_dir, spawn_mock_with};
use rcgen::{KeyPair, PublicKeyData, SignatureAlgorithm};
#[cfg(unix)]
use tracing::subscriber;
use x509_parser::prelude::{FromDer as _, X509Certificate, X509CertificationRequest};

/// The public key from a CSR.
struct CsrKey {
    algorithm: &'static SignatureAlgorithm,
    bits: Vec<u8>,
}

impl PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.bits
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

/// The payload of the signed request `request`.
fn jws_payload(request: &CapturedRequest) -> Result<serde_json::Value> {
    let jws: serde_json::Value = serde_json::from_slice(&request.body)?;
    let payload = jws
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .context("JWS has a payload")?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}

/// Issue a certificate for the key in the last CSR.
fn issue_for_last_csr(requests: &[CapturedRequest]) -> Result<Vec<u8>> {
    let finalize = requests
        .iter()
        .rfind(|request| request.path == "/finalize/1")
        .context("the order was finalized")?;
    let payload = jws_payload(finalize)?;
    let csr = payload
        .get("csr")
        .and_then(serde_json::Value::as_str)
        .context("finalize has a CSR")?;
    let der = URL_SAFE_NO_PAD.decode(csr)?;
    let (_, parsed) = X509CertificationRequest::from_der(&der)?;
    let public_key = &parsed.certification_request_info.subject_pki;
    let key = [
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ED25519,
    ]
    .into_iter()
    .map(|algorithm| CsrKey {
        algorithm,
        bits: public_key.subject_public_key.data.to_vec(),
    })
    .find(|key| key.subject_public_key_info() == public_key.raw)
    .context("the mock CA knows the key type")?;
    Ok(leaf_for(&key)?.into_bytes())
}

/// Whether the certificate and the unencrypted key belong together.
pub(super) fn is_pair(cert_pem: &str, key_pem: &str) -> Result<bool> {
    let der = first_certificate(cert_pem)?;
    let (_, cert) = X509Certificate::from_der(&der)?;
    let key = KeyPair::from_pem(key_pem)?;
    Ok(cert.public_key().subject_public_key.data.as_ref() == key.public_key_raw())
}

/// A new private key and a certificate for it.
pub(super) fn new_pair() -> Result<(String, String)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    Ok((leaf_for(&key)?, key.serialize_pem()))
}

/// A leaf for `example.com`, valid for 60 days, signed by a throwaway CA.
/// ARI needs the Authority Key Identifier that this gives it.
fn leaf_for(public_key: &impl PublicKeyData) -> Result<String> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer};

    let algorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.distinguished_name
        .push(DnType::CommonName, "Throwaway Test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca, KeyPair::generate_for(algorithm)?);

    let mut leaf = CertificateParams::new(vec!["example.com".to_owned()])?;
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_after = time::OffsetDateTime::now_utc().saturating_add(time::Duration::days(60));
    Ok(leaf.signed_by(public_key, &issuer)?.pem())
}

pub(super) fn json_route(
    method: &'static str,
    path_prefix: &'static str,
    status_line: &'static str,
    location: Option<String>,
    body: &serde_json::Value,
) -> Route {
    let mut extra_headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    extra_headers.extend(location.map(|url| ("Location".to_owned(), url)));
    Route {
        method,
        path_prefix,
        status_line,
        extra_headers,
        body: body.to_string().into_bytes(),
    }
}

fn dns_challenge(base: &str, status: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "dns-01",
        "url": format!("{base}/challenge/1"),
        "status": status,
        "token": "a-token-from-the-mock-ca",
    })
}

/// One mock CA, one temporary directory, and the command line to run.
pub(super) struct Flow {
    tmp: tempfile::TempDir,
    base: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl Flow {
    pub(super) async fn new() -> Result<Self> {
        Self::with_order_errors(&[]).await
    }

    /// The CA answers with `routes` instead of the usual routes for the same
    /// paths. `BASE` in a body stands for its URL.
    pub(super) async fn with_routes(routes: Vec<Route>) -> Result<Self> {
        Self::build(&[], &["valid"], None, routes).await
    }

    /// `newOrder` answers with these problem types first (HTTP 409), and only
    /// then accepts an order.
    async fn with_order_errors(problems: &[&str]) -> Result<Self> {
        Self::build(problems, &["valid"], None, Vec::new()).await
    }

    /// The first run has to pass a challenge.
    #[cfg(unix)]
    pub(super) async fn with_challenge() -> Result<Self> {
        Self::build(&[], &["pending", "valid"], None, Vec::new()).await
    }

    /// The CA answers the certificate download with `body`.
    pub(super) async fn with_download(body: &str) -> Result<Self> {
        Self::build(&[], &["valid"], Some(body), Vec::new()).await
    }

    /// The CA has a directory without `revokeCert`, and answers nothing else.
    pub(super) async fn without_revocation() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let directory = serde_json::json!({
            "newNonce": format!("{base}/new-nonce"),
            "newAccount": format!("{base}/new-account"),
            "newOrder": format!("{base}/new-order"),
            "keyChange": format!("{base}/key-change"),
        });
        let route = json_route("GET", "/directory", "HTTP/1.1 200 OK", None, &directory);
        let flow = Self {
            tmp: hook_dir()?,
            base,
            requests: spawn_mock_with(listener, vec![route], None),
        };
        let account_key = AccountKey::generate(KeyAlgorithm::Es256)?;
        fs::write(flow.path("account.key"), account_key.to_pkcs8_pem()?)?;
        Ok(flow)
    }

    /// `problems` as in [`Self::with_order_errors`]. The authorization and its
    /// dns-01 challenge go through `authz_states`, one per request. `download`
    /// replaces the certificate. `changed` as in [`Self::with_routes`].
    #[expect(
        clippy::too_many_lines,
        reason = "the mock CA route table is clearer in one place"
    )]
    async fn build(
        problems: &[&str],
        authz_states: &[&str],
        download: Option<&str>,
        changed: Vec<Route>,
    ) -> Result<Self> {
        const OK: &str = "HTTP/1.1 200 OK";
        const CREATED: &str = "HTTP/1.1 201 Created";
        const CONFLICT: &str = "HTTP/1.1 409 Conflict";

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let order = serde_json::json!({
            "status": "valid",
            "identifiers": [{ "type": "dns", "value": "example.com" }],
            "authorizations": [format!("{base}/authz/1")],
            "finalize": format!("{base}/finalize/1"),
            "certificate": format!("{base}/cert/1"),
        });

        let mut routes = vec![
            json_route(
                "GET",
                "/directory",
                OK,
                None,
                &serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                    "revokeCert": format!("{base}/revoke-cert"),
                    "keyChange": format!("{base}/key-change"),
                    "renewalInfo": format!("{base}/renewal-info"),
                }),
            ),
            json_route("HEAD", "/new-nonce", OK, None, &serde_json::json!("")),
            json_route(
                "GET",
                "/renewal-info",
                OK,
                None,
                &serde_json::json!({ "suggestedWindow": {
                    "start": "2000-01-01T00:00:00Z", "end": "2000-01-02T00:00:00Z",
                }}),
            ),
            json_route(
                "POST",
                "/new-account",
                CREATED,
                Some(format!("{base}/account/1")),
                &serde_json::json!({ "status": "valid" }),
            ),
        ];
        for problem in problems {
            routes.push(json_route(
                "POST",
                "/new-order",
                CONFLICT,
                None,
                &serde_json::json!({
                    "type": format!("urn:ietf:params:acme:error:{problem}"),
                    "detail": "refused by the mock CA",
                }),
            ));
        }
        routes.extend([
            json_route(
                "POST",
                "/new-order",
                CREATED,
                Some(format!("{base}/order/1")),
                &order,
            ),
            json_route(
                "POST",
                "/challenge/1",
                OK,
                None,
                &dns_challenge(&base, "processing"),
            ),
            json_route("POST", "/finalize/1", OK, None, &order),
            json_route("POST", "/revoke-cert", OK, None, &serde_json::json!("")),
            Route {
                method: "POST",
                path_prefix: "/cert/1",
                status_line: OK,
                extra_headers: vec![],
                body: download.unwrap_or_default().as_bytes().to_vec(),
            },
        ]);

        for state in authz_states {
            routes.push(json_route(
                "POST",
                "/authz/1",
                OK,
                None,
                &serde_json::json!({
                    "status": state,
                    "identifier": { "type": "dns", "value": "example.com" },
                    "challenges": [dns_challenge(&base, state)],
                }),
            ));
        }

        let is_changed = |path: &str| changed.iter().any(|route| route.path_prefix == path);
        let issues = download.is_none() && !is_changed("/cert/1");
        routes.retain(|route| !is_changed(route.path_prefix));
        for mut route in changed {
            route.body = String::from_utf8(route.body)?
                .replace("BASE", &base)
                .into_bytes();
            routes.push(route);
        }

        let flow = Self {
            tmp: hook_dir()?,
            base,
            requests: spawn_mock_with(
                listener,
                routes,
                issues.then_some(("/cert/1", issue_for_last_csr)),
            ),
        };
        let account_key = AccountKey::generate(KeyAlgorithm::Es256)?;
        fs::write(flow.path("account.key"), account_key.to_pkcs8_pem()?)?;
        Ok(flow)
    }

    /// The URL of `path` at the mock CA.
    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The path of every request so far.
    pub(super) fn requested_paths(&self) -> Result<Vec<String>> {
        Ok(collect_captured(&self.requests)?
            .into_iter()
            .map(|request| request.path)
            .collect())
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    pub(super) fn read(&self, name: &str) -> Result<String> {
        fs::read_to_string(self.path(name)).with_context(|| format!("read {name}"))
    }

    /// Put an old certificate and its key on disk and return both.
    pub(super) fn write_old_pair(&self) -> Result<(String, String)> {
        let (cert, key) = new_pair()?;
        fs::write(self.path("cert.pem"), &cert)?;
        fs::write(self.path("key.pem"), &key)?;
        Ok((cert, key))
    }

    /// Whether `cert.pem` and `key.pem` belong together.
    pub(super) fn has_pair(&self) -> Result<bool> {
        is_pair(&self.read("cert.pem")?, &self.read("key.pem")?)
    }

    /// `run` with `cert.pem` and `key.pem` as outputs.
    pub(super) async fn run(&self, extra: &[&str]) -> Result<()> {
        self.run_to(&self.path("cert.pem"), &self.path("key.pem"), extra)
            .await
    }

    pub(super) async fn run_to(&self, cert: &Path, key: &Path, extra: &[&str]) -> Result<()> {
        self.run_with(&CleanupRegistry::new(), cert, key, extra)
            .await
    }

    /// [`Self::run_to`] with the registry that Ctrl-C uses.
    pub(super) async fn run_with(
        &self,
        registry: &CleanupRegistry,
        cert: &Path,
        key: &Path,
        extra: &[&str],
    ) -> Result<()> {
        let cert_arg = cert.display().to_string();
        let key_arg = key.display().to_string();
        let mut args = vec!["run", "--cert-output", &cert_arg, "--key-output", &key_arg];
        args.extend(extra);
        args.push("example.com");
        let cli = self.cli(&args)?;
        let Commands::Run(run_args) = &cli.command else {
            anyhow::bail!("not a `run` command");
        };
        cmd_run(&cli, run_args, registry).await
    }

    /// The command line `args` for this mock CA and its account key.
    pub(super) fn cli(&self, args: &[&str]) -> Result<Cli> {
        let directory = format!("{}/directory", self.base);
        let account_key = self.path("account.key").display().to_string();
        let mut command_line = vec![
            "acme-client-rs",
            "--insecure",
            "--silent",
            "--directory",
            &directory,
            "--account-key",
            &account_key,
        ];
        command_line.extend(args);
        Ok(<Cli as clap::Parser>::try_parse_from(command_line)?)
    }

    /// Any command except `run` and `show-config`.
    pub(super) async fn command(&self, args: &[&str]) -> Result<()> {
        let cli = self.cli(args)?;
        handle_simple_command(&cli, &cli.command).await
    }

    pub(super) fn folder(&self) -> &Path {
        self.tmp.path()
    }

    /// The names of all files, sorted, without lock files: those always stay.
    pub(super) fn file_names(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(self.folder())?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        names.retain(|name| !name.starts_with(".acme-lock."));
        names.sort();
        Ok(names)
    }

    /// Save a new pair with [`torn_write`] and return the error text.
    pub(super) async fn save_with_torn_write(&self) -> Result<String> {
        let cert = new_pair()?.0;
        Ok(error_of(
            save_in(self.folder(), &cert, NEW_KEY, torn_write).await,
        ))
    }

    /// The payload of every `newOrder` request, oldest first.
    pub(super) fn orders(&self) -> Result<Vec<serde_json::Value>> {
        self.payloads("/new-order")
    }

    /// The payload of every signed request to `path`, oldest first.
    pub(super) fn payloads(&self, path: &str) -> Result<Vec<serde_json::Value>> {
        collect_captured(&self.requests)?
            .iter()
            .filter(|request| request.path == path)
            .map(jws_payload)
            .collect()
    }
}

/// Save `cert` and `key` as `cert.pem` and `key.pem` in `folder`, as `run` does,
/// and with its lock. `writer` writes the certificate.
pub(super) async fn save_in(
    folder: &Path,
    cert: &str,
    key: &str,
    writer: fn(&Path, &[u8]) -> io::Result<()>,
) -> Result<()> {
    let paths = [folder.join("cert.pem"), folder.join("key.pem")];
    save_to([&paths[0], &paths[1]], cert, key, writer).await
}

/// [`save_in`] with any paths for the certificate and the key.
pub(super) async fn save_to(
    paths: [&Path; 2],
    cert: &str,
    key: &str,
    writer: fn(&Path, &[u8]) -> io::Result<()>,
) -> Result<()> {
    let cli = <Cli as clap::Parser>::try_parse_from([
        "acme-client-rs",
        "run",
        "--cert-output",
        &paths[0].display().to_string(),
        "--key-output",
        &paths[1].display().to_string(),
        "example.com",
    ])?;
    let Commands::Run(args) = &cli.command else {
        anyhow::bail!("not a `run` command");
    };
    let registry = CleanupRegistry::new();
    let challenge = ChallengeType::parse_strict(&args.challenge_type)?;
    let key_file = if paths[0].exists() {
        KeyFile::Replace
    } else {
        KeyFile::Create
    };
    let ctx = RunContext::build(&cli, args, challenge, &registry)?;
    let issued = Issued {
        pem: cert.to_owned(),
        url: "https://ca.example/cert/1".parse()?,
        recovery: "RECOVERY COMMAND".to_owned(),
    };
    let key_bytes = zeroize::Zeroizing::new(key.as_bytes().to_vec());
    let _lock = run_lock::acquire(paths[1]).await?;
    let new_key = stage_key(&ctx, key_file, key_bytes).await?;
    persist_pair(&ctx, key_file, new_key, &issued, writer).await
}

/// The error text of a run that must fail.
pub(super) fn error_of(result: Result<()>) -> String {
    format!("{:#}", result.expect_err("the run must fail"))
}

// ── The harness itself, and behaviour that must not change ──────────────────

#[tokio::test]
async fn fresh_issue_writes_both_files() -> Result<()> {
    let flow = Flow::new().await?;
    flow.run(&[]).await?;
    assert!(flow.has_pair()?, "the certificate must fit the key");
    assert_eq!(flow.orders()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn fresh_issue_still_refuses_existing_key() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = new_pair()?;
    fs::write(flow.path("key.pem"), &old_key)?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("private key already exists"), "{err}");
    assert_eq!(flow.read("key.pem")?, old_key);
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn missing_output_dir_is_created() -> Result<()> {
    let flow = Flow::new().await?;
    let dir = flow.path("new/nested");
    flow.run_to(&dir.join("cert.pem"), &dir.join("key.pem"), &[])
        .await?;
    assert!(
        is_pair(
            &flow.read("new/nested/cert.pem")?,
            &flow.read("new/nested/key.pem")?
        )?,
        "the certificate must fit the key"
    );
    Ok(())
}

#[tokio::test]
async fn mock_serves_same_route_in_sequence() -> Result<()> {
    let flow = Flow::with_order_errors(&["serverInternal"]).await?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("refused by the mock CA"), "{err}");
    flow.run(&[]).await?;
    assert_eq!(flow.orders()?.len(), 2);
    Ok(())
}

// ── Renewal replaces the key ────────────────────────────────────────────────

#[tokio::test]
async fn renewal_overwrites_existing_key_without_force() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    flow.run(&["--days", "9999"]).await?;
    assert_ne!(flow.read("cert.pem")?, old_cert);
    assert_ne!(flow.read("key.pem")?, old_key);
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

// ── Unusable output paths are found before anything is ordered ──────────────

#[tokio::test]
async fn unwritable_cert_output_refused_before_order() -> Result<()> {
    let flow = Flow::new().await?;
    let dir = flow.path("cert-dir");
    fs::create_dir_all(&dir)?;
    let err = error_of(flow.run_to(&dir, &flow.path("key.pem"), &[]).await);
    assert!(err.contains("--cert-output"), "{err}");
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn unwritable_key_dir_refused_before_order() -> Result<()> {
    let flow = Flow::new().await?;
    fs::write(flow.path("file"), "not a directory")?;
    let key = flow.path("file").join("key.pem");
    let err = error_of(flow.run_to(&flow.path("cert.pem"), &key, &[]).await);
    assert!(err.contains("--key-output"), "{err}");
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_key_refused_before_order() -> Result<()> {
    use std::os::unix::fs::symlink;
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    fs::rename(flow.path("key.pem"), flow.path("real.pem"))?;
    symlink(flow.path("real.pem"), flow.path("key.pem"))?;
    let err = error_of(flow.run(&["--days", "9999"]).await);
    assert!(err.contains("symlink"), "{err}");
    assert_eq!(flow.read("real.pem")?, old_key);
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn generated_account_key_with_password_file_is_encrypted() -> Result<()> {
    use crate::account_key::load_account_key_with_password;

    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    let password_file = flow.path("account-password.txt");
    fs::write(&password_file, "hunter2\n")?;
    let password_file_arg = password_file.display().to_string();
    flow.run(&[
        "--generate-account-key-if-missing",
        "--account-key-password-file",
        &password_file_arg,
    ])
    .await?;
    let pem = flow.read("account.key")?;
    assert!(
        pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        "generated account key must be encrypted: {pem}"
    );
    let key = load_account_key_with_password(&flow.path("account.key"), Some("hunter2")).await?;
    assert!(key.jwk()?.get("kty").is_some(), "key must load");
    Ok(())
}

#[tokio::test]
async fn generated_account_key_refuses_blank_password_file() -> Result<()> {
    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    let password_file = flow.path("account-password.txt");
    fs::write(&password_file, "\n")?;
    let password_file_arg = password_file.display().to_string();
    let err = error_of(
        flow.run(&[
            "--generate-account-key-if-missing",
            "--account-key-password-file",
            &password_file_arg,
        ])
        .await,
    );
    assert!(err.contains("password"), "{err}");
    assert!(
        !flow.path("account.key").exists(),
        "no account key may be written"
    );
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn key_rollover_refuses_blank_new_key_password_file_before_contacting_ca() -> Result<()> {
    let flow = Flow::new().await?;
    let new_key = AccountKey::generate(KeyAlgorithm::Es256)?;
    let new_key_path = flow.path("new-account.key");
    fs::write(&new_key_path, new_key.to_pkcs8_pem()?)?;
    let password_file = flow.path("new-password.txt");
    fs::write(&password_file, "\n")?;
    let directory = format!("{}/directory", flow.base);
    let account_key = flow.path("account.key").display().to_string();
    let cli = <Cli as clap::Parser>::try_parse_from([
        "acme-client-rs",
        "--insecure",
        "--silent",
        "--directory",
        &directory,
        "--account-key",
        &account_key,
        "key-rollover",
        "--new-key",
        &new_key_path.display().to_string(),
        "--new-key-password-file",
        &password_file.display().to_string(),
    ])?;

    let err = error_of(handle_simple_command(&cli, &cli.command).await);
    assert!(err.contains("password"), "{err}");
    assert!(
        collect_captured(&flow.requests)?.is_empty(),
        "the CA may not be contacted"
    );
    Ok(())
}

#[tokio::test]
async fn account_key_as_key_output_refused() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    let account_key = flow.read("account.key")?;
    let err = error_of(
        flow.run_to(
            &flow.path("cert.pem"),
            &flow.path("account.key"),
            &["--days", "9999"],
        )
        .await,
    );
    assert!(err.contains("is the account key"), "{err}");
    assert_eq!(flow.read("account.key")?, account_key);
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn reuse_account_key_as_key_output_refused() -> Result<()> {
    let flow = Flow::new().await?;
    let account_key = flow.read("account.key")?;
    let account_key_path = flow.path("account.key").display().to_string();
    let err = error_of(
        flow.run_to(
            &flow.path("cert.pem"),
            &flow.path("account.key"),
            &["--reuse-key", &account_key_path],
        )
        .await,
    );
    assert!(err.contains("is the account key"), "{err}");
    assert!(err.contains(&account_key_path), "{err}");
    assert_eq!(flow.read("account.key")?, account_key);
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn reuse_account_key_with_other_key_output_refused() -> Result<()> {
    let flow = Flow::new().await?;
    let account_key = flow.read("account.key")?;
    let account_key_path = flow.path("account.key").display().to_string();
    let err = error_of(
        flow.run_to(
            &flow.path("cert.pem"),
            &flow.path("key.pem"),
            &["--reuse-key", &account_key_path],
        )
        .await,
    );
    assert!(err.contains("--reuse-key"), "{err}");
    assert!(err.contains(&account_key_path), "{err}");
    assert_eq!(flow.read("account.key")?, account_key);
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

#[tokio::test]
async fn reuse_key_equal_to_key_output_still_succeeds() -> Result<()> {
    let flow = Flow::new().await?;
    let key = AccountKey::generate(KeyAlgorithm::Es256)?.to_pkcs8_pem()?;
    fs::write(flow.path("key.pem"), &key)?;
    let key_path = flow.path("key.pem").display().to_string();
    flow.run(&["--reuse-key", &key_path]).await?;
    assert!(flow.has_pair()?, "the certificate must fit the key");
    assert_eq!(flow.read("key.pem")?, key);
    assert_eq!(flow.orders()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn output_checks_leave_no_files_behind() -> Result<()> {
    let flow = Flow::new().await?;
    flow.run(&[]).await?;
    let expected = ["account.key", "cert.pem", "key.pem"];
    assert_eq!(flow.file_names()?, expected);
    // A renewal makes a backup of the key and deletes it again.
    flow.run(&[]).await?;
    assert_eq!(flow.file_names()?, expected);
    Ok(())
}

// ── A certificate that cannot be saved ──────────────────────────────────────

const NEW_KEY: &str = "new key, not a real one\n";

/// Fails like a full disk: the old content is gone, the new is incomplete.
fn torn_write(path: &Path, _pem: &[u8]) -> io::Result<()> {
    fs::write(path, "torn")?;
    Err(io::Error::other("disk full"))
}

#[tokio::test]
async fn failed_cert_write_restores_old_pair() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    let err = flow.save_with_torn_write().await?;
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_eq!(flow.read("key.pem")?, old_key);
    assert!(err.contains("disk full"), "{err}");
    assert!(err.contains("were restored"), "{err}");
    let order = err.find("cp ").zip(err.find("mv "));
    assert!(order.is_some_and(|(cp, mv)| cp < mv), "{err}");
    Ok(())
}

#[tokio::test]
async fn fresh_issue_failed_cert_write_keeps_key() -> Result<()> {
    let flow = Flow::new().await?;
    let err = flow.save_with_torn_write().await?;
    assert_eq!(flow.read("key.pem")?, NEW_KEY);
    assert!(err.contains("disk full"), "{err}");
    assert!(err.contains("RECOVERY COMMAND"), "{err}");
    Ok(())
}

#[test]
fn recovery_command_is_complete_and_quoted() -> Result<()> {
    let cli = <Cli as clap::Parser>::try_parse_from([
        "acme-client-rs",
        "--directory",
        "https://ca.example/dir",
        "--account-key",
        "/etc/acme/it's.key",
        "run",
        "--cert-output",
        "/etc/ssl/cert.pem",
        "example.com",
    ])?;
    let Commands::Run(args) = &cli.command else {
        anyhow::bail!("not a `run` command");
    };
    let registry = CleanupRegistry::new();
    let challenge = ChallengeType::parse_strict(&args.challenge_type)?;
    let ctx = RunContext::build(&cli, args, challenge, &registry)?;
    assert_eq!(
        recovery_command(
            &ctx,
            Some("https://ca.example/acct/1"),
            "https://ca.example/cert/1;$(id)"
        ),
        r"acme-client-rs --directory 'https://ca.example/dir' --account-key '/etc/acme/it'\''s.key' --account-url 'https://ca.example/acct/1' download-cert --output '/etc/ssl/cert.pem' 'https://ca.example/cert/1;$(id)'"
    );
    Ok(())
}

// ── The CA already issued a replacement (RFC 9773 §5) ───────────────────────

#[tokio::test]
async fn already_replaced_retries_without_replaces() -> Result<()> {
    let flow = Flow::with_order_errors(&["alreadyReplaced"]).await?;
    drop(flow.write_old_pair()?);
    flow.run(&["--ari"]).await?;
    let orders = flow.orders()?;
    assert_eq!(orders.len(), 2);
    let replaces: Vec<bool> = orders
        .iter()
        .map(|order| order.get("replaces").is_some())
        .collect();
    assert_eq!(replaces, [true, false]);
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

#[tokio::test]
async fn already_replaced_is_retried_only_once() -> Result<()> {
    let flow = Flow::with_order_errors(&["alreadyReplaced", "alreadyReplaced"]).await?;
    let (old_cert, _) = flow.write_old_pair()?;
    let err = error_of(flow.run(&["--ari"]).await);
    assert!(err.contains("alreadyReplaced"), "{err}");
    assert_eq!(flow.orders()?.len(), 2);
    assert_eq!(flow.read("cert.pem")?, old_cert);
    Ok(())
}

#[tokio::test]
async fn other_order_errors_are_not_retried() -> Result<()> {
    let flow = Flow::with_order_errors(&["rateLimited"]).await?;
    drop(flow.write_old_pair()?);
    let err = error_of(flow.run(&["--ari"]).await);
    assert!(err.contains("rateLimited"), "{err}");
    assert_eq!(flow.orders()?.len(), 1);
    Ok(())
}

/// A path that not even root can write to if the check is missing.
#[cfg(target_os = "linux")]
const SYSTEM_PATH: &str = "/proc/acme-test";

#[cfg(target_os = "linux")]
#[tokio::test]
async fn system_locations_refused_before_anything_happens() -> Result<()> {
    let system = Path::new(SYSTEM_PATH);
    for (option, cert, key, extra) in [
        ("--cert-output", Some(system), None, vec![]),
        ("--key-output", None, Some(system), vec![]),
        (
            "--challenge-dir",
            None,
            None,
            vec!["--challenge-dir", SYSTEM_PATH],
        ),
    ] {
        let flow = Flow::new().await?;
        fs::remove_file(flow.path("account.key"))?;
        let mut args = vec!["--generate-account-key-if-missing"];
        args.extend(extra);
        let default_cert = flow.path("cert.pem");
        let default_key = flow.path("key.pem");
        let result = flow
            .run_to(
                cert.unwrap_or(&default_cert),
                key.unwrap_or(&default_key),
                &args,
            )
            .await;
        assert!(
            !flow.path("account.key").exists(),
            "{option}: no account key may be created"
        );
        assert!(
            collect_captured(&flow.requests)?.is_empty(),
            "{option}: the CA may not be contacted"
        );
        let err = error_of(result);
        assert!(err.contains(option), "{err}");
        assert!(err.contains("refusing to write to"), "{err}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn download_cert_refuses_system_locations() -> Result<()> {
    use crate::handlers::order::cmd_download_cert;
    let flow = Flow::new().await?;
    let directory = format!("{}/directory", flow.base);
    let account_key = flow.path("account.key").display().to_string();
    let cli = <Cli as clap::Parser>::try_parse_from([
        "acme-client-rs",
        "--insecure",
        "--silent",
        "--directory",
        &directory,
        "--account-key",
        &account_key,
        "list-profiles",
    ])?;
    let url = format!("{}/cert/1", flow.base);
    let result = cmd_download_cert(&cli, &url, Path::new(SYSTEM_PATH)).await;
    let err = error_of(result);
    assert!(err.contains("refusing to write to"), "{err}");
    assert!(
        collect_captured(&flow.requests)?.is_empty(),
        "the CA may not be contacted"
    );
    Ok(())
}

// ── DNS records that a failing cleanup hook leaves behind ───────────────────

#[cfg(unix)]
#[tokio::test]
async fn failing_cleanup_hook_is_reported_after_failed_validation() -> Result<()> {
    let flow = Flow::build(&[], &["pending", "invalid"], None, Vec::new()).await?;
    let hook = flow.path("hook.sh");
    write_hook(
        &hook,
        "#!/bin/sh\n[ \"$ACME_ACTION\" = cleanup ] && exit 3\nexit 0\n",
    )?;
    let hook_arg = hook.display().to_string();

    let log = CapturedLog::default();
    let guard = subscriber::set_default(log.subscriber());
    let err = error_of(
        flow.run(&["--challenge-type", "dns-01", "--dns-hook", &hook_arg])
            .await,
    );
    drop(guard);

    assert!(err.contains("validation failed"), "{err}");
    let warnings = log.lines_with("exit status: 3")?;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = warnings.first().context("one warning")?;
    assert!(warning.contains("_acme-challenge.example.com"), "{warning}");
    Ok(())
}
