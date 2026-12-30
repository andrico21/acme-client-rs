//! The key authorization that every challenge proves.

use crate::jws::AccountKey;
use crate::types::ChallengeToken;

/// Key authorization string (RFC 8555 §8.1):
///   `keyAuthorization = token || '.' || base64url(Thumbprint(accountKey))`.
///
/// # Errors
///
/// Fails if the account key's RFC 7638 JWK thumbprint cannot be computed: for
/// an EC key (ES256, ES384, or ES512), when its verifying key's SEC1 point has
/// no x or y coordinate. RSA and Ed25519 thumbprints cannot fail.
pub(crate) fn key_authorization(
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<String> {
    Ok(format!("{token}.{}", account_key.thumbprint()?))
}
