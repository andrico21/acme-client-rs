//! The key authorization that every challenge proves.

use crate::jws::AccountKey;
use crate::types::ChallengeToken;

/// Key authorization string (RFC 8555 §8.1):
///   `keyAuthorization = token || '.' || base64url(Thumbprint(accountKey))`.
pub(crate) fn key_authorization(
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<String> {
    Ok(format!("{token}.{}", account_key.thumbprint()?))
}
