//! Helpers used by more than one command.

use crate::cli::{Cli, OutputFormat};
use crate::dns_check::DnsChecker;
use crate::outln;
use crate::output;
use crate::sanitize;
use crate::types::DnsName;
use crate::types::{Challenge, ChallengeStatus, ChallengeType};
use anyhow::{Context as _, Result};
use std::collections::HashMap;
use std::io;
use tokio::task;

// ── Result emission (JSON or text, respects --silent) ──────────────────────

/// Emit a command's result in either JSON or text form, honoring `--silent`.
///
/// The `json` closure is only invoked on the JSON path, so callers can build
/// `serde_json::Value` lazily without paying for it in text or silent mode.
pub(crate) fn emit_result(
    cli: &Cli,
    json: impl FnOnce() -> serde_json::Value,
    text: impl FnOnce(),
) {
    if cli.silent {
        return;
    }
    if cli.output_format == OutputFormat::Json {
        outln!("{}", json());
    } else {
        text();
    }
}

/// Scrubbed, comma-joined list of the profile names a CA advertises.
pub(crate) fn advertised_profile_names(available: &HashMap<String, String>) -> String {
    available
        .keys()
        .map(|name| sanitize::untrusted_inline(name))
        .collect::<Vec<_>>()
        .join(", ")
}

// ── DNS TXT propagation check (hickory-resolver, see dns_check.rs) ─────────

/// Check whether a DNS TXT record with the expected value exists, using the
/// configured [`DnsChecker`]. Comparison is byte-exact (no substring match).
///
/// # Errors
///
/// Fails if `name` cannot be converted to a hickory DNS name (not expected for
/// a validated [`DnsName`]), if `checker` is in authoritative mode and an NS
/// lookup fails or no authoritative nameserver resolves for the zone, or if
/// the TXT lookup fails for any reason other than "no records found" (which
/// yields `Ok(false)`).
// cancel-safe: single DNS lookup; pure read.
pub(crate) async fn dns_txt_check(
    checker: &DnsChecker,
    name: &DnsName,
    expected: &str,
) -> Result<bool> {
    checker.txt_matches(name, expected).await
}

// ── EAB helper ──────────────────────────────────────────────────────────────

/// Decode the base64url EAB HMAC key and return `(kid, decoded_key)`.
///
/// The decoded HMAC bytes are wrapped in [`secrecy::SecretSlice`] immediately
/// after base64url decode so callers never hold a plain `Vec<u8>`; the only
/// sanctioned exposure point is [`crate::jws::AccountKey::sign_eab`].
///
/// Returns `Ok(None)` when both arguments are `None`.
///
/// # Errors
///
/// Fails if only one of `kid` and `hmac_key_b64` is `Some`, or if the key is
/// not valid unpadded base64url.
pub(crate) fn parse_eab(
    kid: Option<&str>,
    hmac_key_b64: Option<&str>,
) -> Result<Option<(String, secrecy::SecretSlice<u8>)>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    match (kid, hmac_key_b64) {
        (Some(id), Some(key_b64)) => {
            let key_bytes = URL_SAFE_NO_PAD
                .decode(key_b64)
                .ok()
                .context("--eab-hmac-key is not valid base64url")?;
            Ok(Some((id.to_owned(), secrecy::SecretSlice::from(key_bytes))))
        }
        (None, None) => Ok(None),
        _ => anyhow::bail!("--eab-kid and --eab-hmac-key must both be provided"),
    }
}

/// Reject wildcard identifiers paired with a non-DNS challenge type.
///
/// RFC 8555 §7.1.3 / §8.4: wildcard certificates can only be validated via
/// DNS-based challenges. dns-persist-01 (the persistent-DNS draft) is also
/// accepted because it publishes to the same zone. http-01 and tls-alpn-01
/// must hit a literal hostname and cannot satisfy `*.example.com`.
///
/// # Errors
///
/// Fails if any domain starts with `*.` and `challenge_type` is neither
/// `Dns01` nor `DnsPersist01`.
pub(crate) fn check_wildcard_compatible<S>(
    domains: &[S],
    challenge_type: &ChallengeType,
) -> Result<()>
where
    S: AsRef<str>,
{
    let dns_based = matches!(
        challenge_type,
        ChallengeType::Dns01 | ChallengeType::DnsPersist01
    );
    if dns_based {
        return Ok(());
    }
    if let Some(domain) = domains
        .iter()
        .find(|domain| domain.as_ref().starts_with("*."))
    {
        anyhow::bail!(
            "wildcard identifier {:?} requires a DNS-based challenge \
             (dns-01 or dns-persist-01); got {challenge_type}",
            domain.as_ref()
        );
    }
    Ok(())
}

/// Returns true iff the challenge has reached the unrecoverable `invalid` state.
///
/// Per RFC 8555 §7.1.6, `invalid` is a terminal failure state — polling cannot
/// recover. A challenge with `status: "pending"` and an `error` field is NOT
/// failed; it just means a previous validation attempt errored and the CA may
/// retry. Some CAs (e.g. step-ca) validate synchronously and attach errors to
/// still-pending challenges. This is distinct from `valid`, which is also
/// terminal but represents success — callers handle those paths separately.
pub(crate) fn is_challenge_failed(ch: &Challenge) -> bool {
    ch.status == ChallengeStatus::Invalid
}

/// Block until the operator presses Enter, refusing to wait invisibly.
///
/// Every caller prints its prompt through `outln!`. If stdout is a closed pipe
/// that prompt was silently dropped, so waiting on stdin would hang forever
/// with nothing on screen explaining why. Fail with a directive error instead.
///
/// # Errors
///
/// Fails if stdout has already been observed as closed (a broken pipe was
/// latched by an earlier write). The result of the blocking stdin read,
/// including a spawn/join error, is ignored.
// NOT cancel-safe: parks on a blocking stdin read; cancellation abandons the
// spawn_blocking task, which stays parked until the process exits.
pub(crate) async fn wait_for_enter() -> Result<()> {
    anyhow::ensure!(
        !output::stdout_dead(),
        "stdout closed, so the interactive prompt could not be shown; \
         interactive challenge modes need a terminal \u{2014} use --dns-hook or --dns-wait"
    );
    let _unused = task::spawn_blocking(|| io::stdin().read_line(&mut String::new())).await;
    Ok(())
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
    use crate::types::{AcmeError, AcmeErrorType, ChallengeToken};

    fn make_challenge(status: ChallengeStatus, error: Option<AcmeError>) -> Result<Challenge> {
        Ok(Challenge {
            challenge_type: ChallengeType::Http01,
            url: "https://example.com/chall/1".parse()?,
            status,
            validated: None,
            token: Some(ChallengeToken::parse("test-token")?),
            error,
            issuer_domain_names: None,
        })
    }

    fn make_error() -> AcmeError {
        AcmeError {
            error_type: Some(AcmeErrorType::Connection),
            detail: Some("The server could not connect to validation target".to_owned()),
            status: None,
            subproblems: None,
        }
    }

    #[test]
    fn pending_without_error_is_not_terminal() -> Result<()> {
        let ch = make_challenge(ChallengeStatus::Pending, None)?;
        assert!(!is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn pending_with_error_is_not_terminal() -> Result<()> {
        // step-ca returns error on pending challenge after sync validation failure
        let ch = make_challenge(ChallengeStatus::Pending, Some(make_error()))?;
        assert!(!is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn processing_without_error_is_not_terminal() -> Result<()> {
        let ch = make_challenge(ChallengeStatus::Processing, None)?;
        assert!(!is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn invalid_with_error_is_terminal() -> Result<()> {
        let ch = make_challenge(ChallengeStatus::Invalid, Some(make_error()))?;
        assert!(is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn invalid_without_error_is_terminal() -> Result<()> {
        let ch = make_challenge(ChallengeStatus::Invalid, None)?;
        assert!(is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn valid_is_not_terminal() -> Result<()> {
        let ch = make_challenge(ChallengeStatus::Valid, None)?;
        assert!(!is_challenge_failed(&ch));
        Ok(())
    }

    #[test]
    fn e1_advertised_profile_names_are_scrubbed() {
        let mut available = HashMap::new();
        drop(available.insert(
            "\u{1b}[2Jtlsserver\rSPOOFED\u{7}".to_owned(),
            "desc".to_owned(),
        ));
        let rendered = advertised_profile_names(&available);
        assert!(
            !rendered.bytes().any(|byte| byte < 0x20 || byte == 0x7f),
            "CA-advertised names must be scrubbed: {rendered:?}"
        );
        assert!(rendered.contains("tlsserver"), "printable text survives");
    }

    /// A bad EAB key's error does not echo its characters.
    #[test]
    fn eab_base64_error_hides_key_characters() -> Result<()> {
        let Err(err) = parse_eab(Some("k"), Some("ab$cd")) else {
            anyhow::bail!("a bad key was accepted");
        };
        let text = format!("{err:#}");
        assert!(!text.contains('$'), "{text}");
        assert!(!text.contains("36"), "{text}");
        Ok(())
    }
}
