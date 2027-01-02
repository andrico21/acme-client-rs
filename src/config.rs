use crate::fs_secure;
use core::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use tokio::fs;

use anyhow::{Context as _, Result};
use secrecy::SecretString;
use serde::Deserialize;

/// Default config file name probed in the current directory when neither
/// `--config` nor `ACME_CONFIG` is set; its presence only triggers a hint.
pub(crate) const DEFAULT_CONFIG_FILE: &str = "acme-client-rs.toml";

// ── Config structs (all fields optional - CLI/env override) ─────────────────

/// Top-level TOML config file with `[global]`, `[run]`, and `[account]` sections.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// Global options (directory, account key, etc.)
    #[serde(default)]
    pub global: GlobalConfig,

    /// Options for the `run` subcommand.
    #[serde(default)]
    pub run: RunConfig,

    /// Options for the `account` subcommand.
    #[serde(default)]
    pub account: AccountConfig,
}

/// `[global]` config section: ACME directory, account key and URL, output format,
/// connect timeout, DNS-01 check options, and safety opt-outs.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GlobalConfig {
    /// ACME server directory URL.
    pub directory: Option<String>,
    /// Path to the account key (PKCS#8 PEM).
    pub account_key: Option<PathBuf>,
    /// Account URL (after account creation).
    pub account_url: Option<String>,
    /// Output format: "text" or "json".
    pub output_format: Option<String>,
    /// Disable TLS certificate verification.
    pub insecure: Option<bool>,
    /// HTTP connect timeout in seconds (TCP + TLS handshake).
    pub connect_timeout: Option<u64>,
    /// Allow private/loopback/link-local destination IPs (SSRF guard opt-out).
    pub allow_private_network: Option<bool>,
    /// DNS-01 propagation check resolver mode: "authoritative", "cached", or "system".
    pub dns_check_mode: Option<String>,
    /// Require DNSSEC validation for DNS-01 propagation checks.
    pub dns_check_dnssec: Option<bool>,
    /// Downgrade hook ownership/permission violations to warnings (SEC-13 opt-out).
    pub unsafe_hooks: Option<bool>,
}

/// `[run]` config section: domains, challenge settings, certificate outputs, and renewal options.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunConfig {
    /// Contact email address.
    pub contact: Option<String>,
    /// Challenge type: "http-01", "dns-01", "dns-persist-01", or "tls-alpn-01".
    pub challenge_type: Option<String>,
    /// HTTP-01 server port (standalone mode).
    pub http_port: Option<u16>,
    /// Write HTTP-01 challenge files to this directory.
    pub challenge_dir: Option<PathBuf>,
    /// Path to a DNS-01 hook script.
    pub dns_hook: Option<PathBuf>,
    /// Wait up to N seconds for DNS TXT propagation.
    pub dns_wait: Option<u64>,
    /// Max concurrent DNS propagation checks. Must be non-zero: zero permits
    /// deadlock the propagation phase after TXT records are published.
    pub dns_propagation_concurrency: Option<NonZeroUsize>,
    /// Max seconds to wait for challenge validation.
    pub challenge_timeout: Option<u64>,
    /// Save the certificate to this file.
    pub cert_output: Option<PathBuf>,
    /// Save the private key to this file.
    pub key_output: Option<PathBuf>,
    /// Reuse an existing PKCS#8 PEM key for the CSR instead of generating a fresh one.
    pub reuse_key: Option<PathBuf>,
    /// Skip renewal if existing certificate has more than N days remaining.
    pub days: Option<u32>,
    /// Read the private key encryption password from a file.
    pub key_password_file: Option<PathBuf>,
    /// Run a script after each challenge is ready for validation.
    pub on_challenge_ready: Option<PathBuf>,
    /// Run a script after the certificate is issued and saved.
    pub on_cert_issued: Option<PathBuf>,
    /// EAB Key ID from the CA.
    pub eab_kid: Option<String>,
    /// EAB HMAC key (base64url-encoded).
    pub eab_hmac_key: Option<SecretString>,
    /// Pre-authorize identifiers via newAuthz before creating the order.
    pub pre_authorize: Option<bool>,
    /// Use ACME Renewal Information (RFC 9773) to decide when to renew.
    pub ari: Option<bool>,
    /// Reissue the certificate if requested domains differ from existing cert's SANs.
    pub reissue_on_mismatch: Option<bool>,
    /// Print the certificate PEM to stdout after issuance.
    pub print_cert: Option<bool>,
    /// Policy for dns-persist-01 records.
    pub persist_policy: Option<String>,
    /// Unix timestamp for dns-persist-01 persistUntil parameter.
    pub persist_until: Option<u64>,
    /// Domain names.
    pub domains: Option<Vec<String>>,
    /// Certificate key algorithm: "ec-p256", "ec-p384", or "ed25519".
    pub cert_key_algorithm: Option<String>,
    /// Certificate profile (draft-ietf-acme-profiles-01).
    pub profile: Option<String>,
    /// Auto-generate account key at --account-key path if it does not exist.
    pub generate_account_key_if_missing: Option<bool>,
    /// Account key algorithm used when auto-generating: "es256", "es384",
    /// "es512", "rsa2048", "rsa4096", "ed25519".
    pub account_key_algorithm: Option<String>,
}

/// `[account]` config section: account contact addresses and EAB credentials.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountConfig {
    /// Contact email addresses.
    pub contact: Option<Vec<String>>,
    /// EAB Key ID from the CA.
    pub eab_kid: Option<String>,
    /// EAB HMAC key (base64url-encoded).
    pub eab_hmac_key: Option<SecretString>,
}

// ── Loading ─────────────────────────────────────────────────────────────────

impl Config {
    /// Load a config file from the given path.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read, or is not valid TOML for the config
    /// schema (unknown fields are rejected).
    // cancel-safe: reads and parses a file; mutates no external state.
    pub(crate) async fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let config: Self = toml::from_str(&content).map_err(|error| {
            let place = error.span().map_or_else(String::new, |span| {
                format!(" at line {}", line_of(&content, span.start))
            });
            anyhow::anyhow!(
                "failed to parse config file {}{place}; check the syntax, the key names and the types of the values there",
                path.display()
            )
        })?;
        Ok(config)
    }

    /// Check whether the default config file exists in the current directory.
    ///
    /// Returns `false` if the metadata lookup fails.
    // cancel-safe: metadata probe only.
    pub(crate) async fn default_exists() -> bool {
        fs_secure::path_exists(Path::new(DEFAULT_CONFIG_FILE)).await
    }
}

/// The 1-based line number of byte `offset` in `text`.
fn line_of(text: &str, offset: usize) -> usize {
    text.get(..offset)
        .map_or(0, |head| head.matches('\n').count())
        .saturating_add(1)
}

// ── Self-documented template ────────────────────────────────────────────────

/// Return a fully commented TOML config template.
pub(crate) const fn generate_template() -> &'static str {
    include_str!("../acme-client-rs.toml.example")
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::*;
    use anyhow::bail;
    use std::fs::write;

    /// A broken line that holds a secret is not echoed.
    #[tokio::test]
    async fn parse_error_hides_a_broken_secret_line() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        write(&path, "[run]\neab_hmac_key = \"SECRETVALUE123\n")?;
        let Err(error) = Config::load(&path).await else {
            bail!("a broken config was loaded");
        };
        let text = format!("{error:#}");
        assert!(!text.contains("SECRETVALUE123"), "{text}");
        assert!(text.contains("line 2"), "{text}");
        Ok(())
    }

    /// A value of the wrong type is not echoed.
    #[tokio::test]
    async fn type_error_hides_the_value() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        write(&path, "[global]\ninsecure = \"SECRETVALUE123\"\n")?;
        let Err(error) = Config::load(&path).await else {
            bail!("a wrong type was loaded");
        };
        assert!(!format!("{error:#}").contains("SECRETVALUE123"));
        Ok(())
    }

    /// SEC-07 regression: Debug-formatting a populated config must NOT leak
    /// the EAB HMAC secret. `SecretString` redacts itself in Debug output.
    #[test]
    fn debug_format_redacts_eab_hmac_key() {
        let secret_value = "super-secret-hmac-key-value-do-not-leak";
        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig {
                eab_hmac_key: Some(SecretString::from(secret_value.to_owned())),
                ..Default::default()
            },
            account: AccountConfig {
                eab_hmac_key: Some(SecretString::from(secret_value.to_owned())),
                ..Default::default()
            },
        };
        let debug_output = format!("{cfg:?}");
        assert!(
            !debug_output.contains(secret_value),
            "SECURITY: Debug output leaked HMAC secret: {debug_output}"
        );
    }
}
