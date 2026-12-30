//! JWS (JSON Web Signature) implementation for ACME per RFC 8555 §6.2.
//!
//! All ACME requests with a non-empty body MUST use JWS Flattened JSON
//! Serialization.  The protected header MUST include "alg", "nonce", "url",
//! and exactly one of "jwk" or "kid" (mutually exclusive).
//!
//! Supported account key algorithms (JWS `alg` → underlying key types):
//! - ES256 (ECDSA P-256 + SHA-256) - RFC 8555 §6.2 mandatory
//! - ES384 (ECDSA P-384 + SHA-384)
//! - ES512 (ECDSA P-521 + SHA-512)
//! - RS256 (RSASSA-PKCS1-v1.5 + SHA-256) - used for both RSA-2048 and RSA-4096 keys
//! - `EdDSA` (Ed25519)

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use core::fmt;
use core::fmt::Display;
use core::fmt::Formatter;
use rsa::pkcs1v15;
use rsa::pkcs1v15::SigningKey;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use p521::ecdsa::{Signature as P521Signature, SigningKey as P521SigningKey};

/// Supported account key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum KeyAlgorithm {
    /// ECDSA P-256 + SHA-256 (default, RFC 8555 §6.2 mandatory).
    Es256,
    /// ECDSA P-384 + SHA-384.
    Es384,
    /// ECDSA P-521 + SHA-512.
    Es512,
    /// RSA 2048-bit + PKCS#1 v1.5 + SHA-256.
    Rsa2048,
    /// RSA 4096-bit + PKCS#1 v1.5 + SHA-256.
    Rsa4096,
    /// Ed25519 (`EdDSA`).
    Ed25519,
}

impl Display for KeyAlgorithm {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Es256 => write!(f, "ES256"),
            Self::Es384 => write!(f, "ES384"),
            Self::Es512 => write!(f, "ES512"),
            Self::Rsa2048 => write!(f, "RSA-2048"),
            Self::Rsa4096 => write!(f, "RSA-4096"),
            Self::Ed25519 => write!(f, "Ed25519"),
        }
    }
}

// ── Internal key storage ────────────────────────────────────────────────────

enum KeyInner {
    Es256(P256SigningKey),
    Es384(P384SigningKey),
    Es512(P521SigningKey),
    Rs256(Box<SigningKey<Sha256>>),
    Ed25519(ed25519_dalek::SigningKey),
}

/// ACME account key pair - supports ES256, ES384, ES512, RS256, Ed25519.
pub(crate) struct AccountKey {
    inner: KeyInner,
}

/// Compile-time proof that every stored key type still zeroizes its secret on
/// drop.
///
/// `AccountKey` deliberately does not wrap `KeyInner` in `Zeroizing` —
/// that would require `KeyInner: Zeroize`, which these opaque key types cannot
/// cheaply provide — so the guarantee is delegated to the crypto crates and
/// pinned here, where losing it becomes a compile error rather than a silent
/// downgrade. Ed25519's impl is feature-gated, hence the explicit `zeroize`
/// entry in Cargo.toml.
///
const _: fn() = || {
    const fn assert_zeroize_on_drop<T>()
    where
        T: zeroize::ZeroizeOnDrop,
    {
    }
    assert_zeroize_on_drop::<P256SigningKey>();
    assert_zeroize_on_drop::<P384SigningKey>();
    assert_zeroize_on_drop::<P521SigningKey>();
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
    assert_zeroize_on_drop::<SigningKey<Sha256>>();
};

// ── JWS serialization helpers ───────────────────────────────────────────────

/// Account authentication for the JWS protected header (RFC 8555 §6.2).
///
/// Exactly one of `jwk` (pre-account requests such as `newAccount`) or
/// `kid` (all requests after account creation) must be present; the enum
/// makes the both-set / neither-set states unrepresentable.
enum HeaderAuth<'req> {
    Jwk(serde_json::Value),
    Kid(&'req str),
}

/// JWS Protected Header (RFC 8555 §6.2).
struct ProtectedHeader<'req> {
    alg: &'req str,
    auth: HeaderAuth<'req>,
    nonce: &'req str,
    url: &'req str,
}

impl Serialize for ProtectedHeader<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        // Destructure so adding a field forces this impl to be updated.
        let Self {
            alg,
            auth,
            nonce,
            url,
        } = self;
        // Key order matches the previous derive output: alg, (jwk|kid), nonce, url.
        let mut state = serializer.serialize_struct("ProtectedHeader", 4)?;
        state.serialize_field("alg", alg)?;
        match auth {
            HeaderAuth::Jwk(jwk) => state.serialize_field("jwk", jwk)?,
            HeaderAuth::Kid(kid) => state.serialize_field("kid", kid)?,
        }
        state.serialize_field("nonce", nonce)?;
        state.serialize_field("url", url)?;
        state.end()
    }
}

/// JWS Flattened JSON Serialization (RFC 7515 §7.2.2).
#[derive(Serialize)]
struct FlattenedJws {
    protected: String,
    payload: String,
    signature: String,
}

// ── AccountKey implementation ───────────────────────────────────────────────

impl AccountKey {
    /// Generate a new random key pair for the given algorithm.
    pub(crate) fn generate(alg: KeyAlgorithm) -> Result<Self> {
        use p521::elliptic_curve::Generate as _;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let inner = match alg {
            KeyAlgorithm::Es256 => KeyInner::Es256(P256SigningKey::generate_from_rng(&mut rng)),
            KeyAlgorithm::Es384 => KeyInner::Es384(P384SigningKey::generate_from_rng(&mut rng)),
            KeyAlgorithm::Es512 => KeyInner::Es512(P521SigningKey::generate_from_rng(&mut rng)),
            KeyAlgorithm::Rsa2048 => {
                let key = rsa::PrivateKey::new(&mut rng, 2048)
                    .context("failed to generate RSA-2048 key")?;
                KeyInner::Rs256(Box::new(SigningKey::<Sha256>::new(key)))
            }
            KeyAlgorithm::Rsa4096 => {
                let key = rsa::PrivateKey::new(&mut rng, 4096)
                    .context("failed to generate RSA-4096 key")?;
                KeyInner::Rs256(Box::new(SigningKey::<Sha256>::new(key)))
            }
            KeyAlgorithm::Ed25519 => {
                KeyInner::Ed25519(ed25519_dalek::SigningKey::generate(&mut rng))
            }
        };
        Ok(Self { inner })
    }

    /// Load an account key from a PKCS#8 PEM string, optionally decrypting
    /// an encrypted PKCS#8 envelope (PEM label `ENCRYPTED PRIVATE KEY`,
    /// PBES2/scrypt+AES-256-CBC) with the supplied password.
    ///
    /// SEC-08: account-key-at-rest encryption. Opt-in via password; absence
    /// of password against an encrypted key returns a directive error
    /// pointing at the relevant CLI flag.
    pub(crate) fn from_pkcs8_pem_with_password(
        pem_data: &str,
        password: Option<&str>,
    ) -> Result<Self> {
        let parsed = pem::parse(pem_data).context("failed to parse PKCS#8 PEM data")?;
        let is_encrypted = parsed.tag() == "ENCRYPTED PRIVATE KEY";

        if is_encrypted {
            let secret = password.ok_or_else(|| {
                anyhow::anyhow!(
                    "account key is encrypted PKCS#8 but no password supplied; \
                     pass --account-key-password or --account-key-password-file"
                )
            })?;
            let enc = pkcs8::EncryptedPrivateKeyInfoRef::try_from(parsed.contents())
                .map_err(|error| anyhow::anyhow!("failed to parse encrypted PKCS#8: {error}"))?;
            let decrypted = enc.decrypt(secret.as_bytes()).map_err(|_reason| {
                anyhow::anyhow!("failed to decrypt account key (wrong password?)")
            })?;
            return Self::from_pkcs8_der_unencrypted(decrypted.as_bytes());
        }

        Self::from_pkcs8_pem_unencrypted(pem_data)
    }

    fn from_pkcs8_der_unencrypted(der: &[u8]) -> Result<Self> {
        use p256::pkcs8::DecodePrivateKey as _;

        if let Ok(sk) = p256::SecretKey::from_pkcs8_der(der) {
            return Ok(Self {
                inner: KeyInner::Es256(P256SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = p384::SecretKey::from_pkcs8_der(der) {
            return Ok(Self {
                inner: KeyInner::Es384(P384SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = p521::SecretKey::from_pkcs8_der(der) {
            return Ok(Self {
                inner: KeyInner::Es512(P521SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = rsa::PrivateKey::from_pkcs8_der(der) {
            return Ok(Self {
                inner: KeyInner::Rs256(Box::new(SigningKey::<Sha256>::new(sk))),
            });
        }
        if let Ok(sk) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
            return Ok(Self {
                inner: KeyInner::Ed25519(sk),
            });
        }

        bail!(
            "unsupported or invalid PKCS#8 DER key \
             (supported: ES256, ES384, ES512, RS256, Ed25519)"
        )
    }

    fn from_pkcs8_pem_unencrypted(pem_data: &str) -> Result<Self> {
        use p256::pkcs8::DecodePrivateKey as _;

        if let Ok(sk) = p256::SecretKey::from_pkcs8_pem(pem_data) {
            return Ok(Self {
                inner: KeyInner::Es256(P256SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = p384::SecretKey::from_pkcs8_pem(pem_data) {
            return Ok(Self {
                inner: KeyInner::Es384(P384SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = p521::SecretKey::from_pkcs8_pem(pem_data) {
            return Ok(Self {
                inner: KeyInner::Es512(P521SigningKey::from(sk)),
            });
        }
        if let Ok(sk) = rsa::PrivateKey::from_pkcs8_pem(pem_data) {
            return Ok(Self {
                inner: KeyInner::Rs256(Box::new(SigningKey::<Sha256>::new(sk))),
            });
        }
        if let Ok(sk) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem_data) {
            return Ok(Self {
                inner: KeyInner::Ed25519(sk),
            });
        }

        bail!(
            "unsupported or invalid PKCS#8 PEM key \
             (supported: ES256, ES384, ES512, RS256, Ed25519)"
        )
    }

    /// Export the account key as a PKCS#8 PEM string.
    pub(crate) fn to_pkcs8_pem(&self) -> Result<String> {
        use p256::pkcs8::{EncodePrivateKey as _, LineEnding};

        match &self.inner {
            KeyInner::Es256(sk) => {
                let secret = p256::SecretKey::from_bytes(&sk.to_bytes())
                    .context("failed to reconstruct P-256 secret key")?;
                let pem = secret
                    .to_pkcs8_pem(LineEnding::LF)
                    .context("failed to encode key to PKCS#8 PEM")?;
                Ok(pem.to_string())
            }
            KeyInner::Es384(sk) => {
                let secret = p384::SecretKey::from_bytes(&sk.to_bytes())
                    .context("failed to reconstruct P-384 secret key")?;
                let pem = secret
                    .to_pkcs8_pem(LineEnding::LF)
                    .context("failed to encode key to PKCS#8 PEM")?;
                Ok(pem.to_string())
            }
            KeyInner::Es512(sk) => {
                let secret = p521::SecretKey::from_bytes(&sk.to_bytes())
                    .context("failed to reconstruct P-521 secret key")?;
                let pem = secret
                    .to_pkcs8_pem(LineEnding::LF)
                    .context("failed to encode key to PKCS#8 PEM")?;
                Ok(pem.to_string())
            }
            KeyInner::Rs256(sk) => {
                let pem = sk
                    .to_pkcs8_pem(LineEnding::LF)
                    .context("failed to encode key to PKCS#8 PEM")?;
                Ok(pem.to_string())
            }
            KeyInner::Ed25519(sk) => {
                let pem = sk
                    .to_pkcs8_pem(LineEnding::LF)
                    .context("failed to encode key to PKCS#8 PEM")?;
                Ok(pem.to_string())
            }
        }
    }

    /// JWS algorithm identifier (RFC 7518).
    pub(crate) const fn alg(&self) -> &'static str {
        match &self.inner {
            KeyInner::Es256(_) => "ES256",
            KeyInner::Es384(_) => "ES384",
            KeyInner::Es512(_) => "ES512",
            KeyInner::Rs256(_) => "RS256",
            KeyInner::Ed25519(_) => "EdDSA",
        }
    }

    /// Build the JWK (public-key only) as a JSON value (RFC 7517).
    pub(crate) fn jwk(&self) -> Result<serde_json::Value> {
        Ok(match &self.inner {
            KeyInner::Es256(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = pt.x().context("ES256 verifying key has no x coordinate")?;
                let y = pt.y().context("ES256 verifying key has no y coordinate")?;
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                })
            }
            KeyInner::Es384(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = pt.x().context("ES384 verifying key has no x coordinate")?;
                let y = pt.y().context("ES384 verifying key has no y coordinate")?;
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-384",
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                })
            }
            KeyInner::Es512(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = pt.x().context("ES512 verifying key has no x coordinate")?;
                let y = pt.y().context("ES512 verifying key has no y coordinate")?;
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-521",
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                })
            }
            KeyInner::Rs256(sk) => {
                use rsa::traits::PublicKeyParts as _;
                let inner: &rsa::PrivateKey = AsRef::<rsa::PrivateKey>::as_ref(&**sk);
                serde_json::json!({
                    "kty": "RSA",
                    "n": URL_SAFE_NO_PAD.encode(inner.n_bytes()),
                    "e": URL_SAFE_NO_PAD.encode(inner.e_bytes()),
                })
            }
            KeyInner::Ed25519(sk) => {
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes()),
                })
            }
        })
    }

    /// JWK Thumbprint per RFC 7638.
    ///
    /// Used in key authorizations: `token || '.' || thumbprint`.
    /// Required members in lexicographic order per key type.
    pub(crate) fn thumbprint(&self) -> Result<String> {
        let input = match &self.inner {
            KeyInner::Es256(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = URL_SAFE_NO_PAD
                    .encode(pt.x().context("ES256 verifying key has no x coordinate")?);
                let y = URL_SAFE_NO_PAD
                    .encode(pt.y().context("ES256 verifying key has no y coordinate")?);
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            KeyInner::Es384(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = URL_SAFE_NO_PAD
                    .encode(pt.x().context("ES384 verifying key has no x coordinate")?);
                let y = URL_SAFE_NO_PAD
                    .encode(pt.y().context("ES384 verifying key has no y coordinate")?);
                format!(r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            KeyInner::Es512(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                let x = URL_SAFE_NO_PAD
                    .encode(pt.x().context("ES512 verifying key has no x coordinate")?);
                let y = URL_SAFE_NO_PAD
                    .encode(pt.y().context("ES512 verifying key has no y coordinate")?);
                format!(r#"{{"crv":"P-521","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            KeyInner::Rs256(sk) => {
                use rsa::traits::PublicKeyParts as _;
                let inner: &rsa::PrivateKey = AsRef::<rsa::PrivateKey>::as_ref(&**sk);
                let exponent = URL_SAFE_NO_PAD.encode(inner.e_bytes());
                let n = URL_SAFE_NO_PAD.encode(inner.n_bytes());
                format!(r#"{{"e":"{exponent}","kty":"RSA","n":"{n}"}}"#)
            }
            KeyInner::Ed25519(sk) => {
                let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
                format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#)
            }
        };
        let digest = Sha256::digest(input.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(digest))
    }

    /// Sign a request with JWK in the protected header.
    ///
    /// Per RFC 8555 §6.2 this is used for `newAccount` and for `revokeCert`
    /// when signing with the certificate key.
    // cancel-safe: synchronous pure-CPU signing, no I/O, no awaits — safe to call from cancellable contexts.
    pub(crate) fn sign_with_jwk(&self, payload: &str, nonce: &str, url: &str) -> Result<String> {
        let header = ProtectedHeader {
            alg: self.alg(),
            auth: HeaderAuth::Jwk(self.jwk()?),
            nonce,
            url,
        };
        self.sign_jws(&header, payload)
    }

    /// Sign a request with KID (account URL) in the protected header.
    ///
    /// Per RFC 8555 §6.2 this is used for all requests *after* account
    /// creation.
    // cancel-safe: synchronous pure-CPU signing, no I/O, no awaits — safe to call from cancellable contexts.
    pub(crate) fn sign_with_kid(
        &self,
        payload: &str,
        nonce: &str,
        url: &str,
        kid: &str,
    ) -> Result<String> {
        let header = ProtectedHeader {
            alg: self.alg(),
            auth: HeaderAuth::Kid(kid),
            nonce,
            url,
        };
        self.sign_jws(&header, payload)
    }

    /// Raw signature bytes over the given data.
    fn sign_raw(&self, data: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            KeyInner::Es256(sk) => {
                use p256::ecdsa::signature::Signer as _;
                let sig: P256Signature = sk.try_sign(data).context("ES256 signing failed")?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyInner::Es384(sk) => {
                use p384::ecdsa::signature::Signer as _;
                let sig: P384Signature = sk.try_sign(data).context("ES384 signing failed")?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyInner::Es512(sk) => {
                use p521::ecdsa::signature::Signer as _;
                let sig: P521Signature = sk.try_sign(data).context("ES512 signing failed")?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyInner::Rs256(sk) => {
                use rsa::signature::Signer as _;
                let sig: pkcs1v15::Signature = sk.try_sign(data).context("RS256 signing failed")?;
                let bytes: Box<[u8]> = sig.into();
                Ok(bytes.to_vec())
            }
            KeyInner::Ed25519(sk) => {
                use ed25519_dalek::Signer as _;
                let sig = sk.try_sign(data).context("Ed25519 signing failed")?;
                Ok(sig.to_bytes().to_vec())
            }
        }
    }

    /// Sign the inner JWS for key-change (RFC 8555 Section 7.3.5).
    ///
    /// The inner JWS uses a protected header with `alg`, `jwk` (the NEW
    /// key's public JWK), and `url` (the key-change URL).  No `nonce` or `kid`.
    // cancel-safe: synchronous pure-CPU signing, no I/O, no awaits — safe to call from cancellable contexts.
    pub(crate) fn sign_key_change_inner(&self, payload: &str, url: &str) -> Result<String> {
        let header = serde_json::json!({
            "alg": self.alg(),
            "jwk": self.jwk()?,
            "url": url,
        });
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header)?.as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let signing_input = format!("{protected}.{payload_b64}");
        let sig_bytes = self.sign_raw(signing_input.as_bytes())?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

        let jws = FlattenedJws {
            protected,
            payload: payload_b64,
            signature: sig_b64,
        };
        serde_json::to_string(&jws).context("failed to serialize inner JWS")
    }

    /// Build the inner JWS for External Account Binding (RFC 8555 §7.3.4).
    ///
    /// The payload is the account's public JWK, signed with HMAC-SHA256
    /// using the EAB key provided by the CA. The HMAC key is wrapped in a
    /// [`secrecy::SecretSlice`] so the raw key bytes are only exposed inside
    /// this function (right before being fed to `HmacSha256::new_from_slice`)
    /// and are zeroized on drop.
    // cancel-safe: synchronous pure-CPU signing, no I/O, no awaits — safe to call from cancellable contexts.
    pub(crate) fn sign_eab(
        &self,
        eab_kid: &str,
        hmac_key: &secrecy::SecretSlice<u8>,
        url: &str,
    ) -> Result<serde_json::Value> {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        use secrecy::ExposeSecret as _;
        type HmacSha256 = Hmac<Sha256>;

        let header = serde_json::json!({
            "alg": "HS256",
            "kid": eab_kid,
            "url": url,
        });
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header)?.as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&self.jwk()?)?.as_bytes());
        let signing_input = format!("{protected}.{payload_b64}");

        let mut mac = HmacSha256::new_from_slice(hmac_key.expose_secret())
            .context("invalid HMAC key length")?;
        mac.update(signing_input.as_bytes());
        let sig = mac.finalize().into_bytes();
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);

        Ok(serde_json::json!({
            "protected": protected,
            "payload": payload_b64,
            "signature": sig_b64,
        }))
    }

    /// Produce a JWS Flattened JSON Serialization.
    fn sign_jws(&self, header: &ProtectedHeader<'_>, payload: &str) -> Result<String> {
        let protected = URL_SAFE_NO_PAD.encode(serde_json::to_string(header)?.as_bytes());

        let payload_b64 = if payload.is_empty() {
            String::new()
        } else {
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        };

        let signing_input = format!("{protected}.{payload_b64}");
        let sig_bytes = self.sign_raw(signing_input.as_bytes())?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

        let jws = FlattenedJws {
            protected,
            payload: payload_b64,
            signature: sig_b64,
        };

        serde_json::to_string(&jws).context("failed to serialize JWS")
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test fails by panicking"
)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a test fails by panicking and has no published docs"
)]
mod tests {
    use super::*;
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use secrecy::SecretSlice;

    type HmacSha256 = Hmac<Sha256>;

    #[test]
    fn sign_eab_accepts_secret_slice_and_produces_verifiable_hs256() {
        let account_key = AccountKey::generate(KeyAlgorithm::Es256).expect("generate ES256 key");
        let raw_hmac = vec![0x42_u8; 32];
        let hmac_key = SecretSlice::from(raw_hmac.clone());
        let url = "https://acme.example/acme/new-account";
        let kid = "kid-eab-1";

        let jws = account_key
            .sign_eab(kid, &hmac_key, url)
            .expect("sign_eab succeeds");

        let protected = jws["protected"].as_str().expect("protected b64u");
        let payload = jws["payload"].as_str().expect("payload b64u");
        let signature = jws["signature"].as_str().expect("signature b64u");

        let signing_input = format!("{protected}.{payload}");
        let mut mac =
            HmacSha256::new_from_slice(&raw_hmac).expect("hmac construction with 32-byte key");
        mac.update(signing_input.as_bytes());
        let expected = mac.finalize().into_bytes();
        let expected_b64 = URL_SAFE_NO_PAD.encode(expected);
        assert_eq!(
            signature, expected_b64,
            "sign_eab HS256 signature must match independent HMAC of protected.payload"
        );

        let header_json = URL_SAFE_NO_PAD
            .decode(protected)
            .expect("decode protected b64u");
        let header: serde_json::Value =
            serde_json::from_slice(&header_json).expect("parse protected header");
        assert_eq!(header["alg"], "HS256");
        assert_eq!(header["kid"], kid);
        assert_eq!(header["url"], url);
    }

    #[test]
    fn sign_eab_accepts_variable_length_hmac_keys() {
        let account_key = AccountKey::generate(KeyAlgorithm::Es256).expect("generate ES256 key");
        let url = "https://acme.example/acme/new-account";
        for len in [16_usize, 32, 64, 128] {
            let raw = vec![0xA5_u8; len];
            let key = SecretSlice::from(raw);
            drop(
                account_key
                    .sign_eab("kid-len", &key, url)
                    .unwrap_or_else(|err| panic!("sign_eab failed for key length {len}: {err:#}")),
            );
        }
    }

    #[test]
    fn protected_header_serializes_exact_key_order_for_both_variants() {
        let jwk_header = ProtectedHeader {
            alg: "ES256",
            auth: HeaderAuth::Jwk(serde_json::json!({"kty": "EC"})),
            nonce: "nonce-1",
            url: "https://acme.example/acme/new-account",
        };
        assert_eq!(
            serde_json::to_string(&jwk_header).expect("serialize jwk header"),
            r#"{"alg":"ES256","jwk":{"kty":"EC"},"nonce":"nonce-1","url":"https://acme.example/acme/new-account"}"#,
        );

        let kid_header = ProtectedHeader {
            alg: "ES256",
            auth: HeaderAuth::Kid("https://acme.example/acme/acct/1"),
            nonce: "nonce-2",
            url: "https://acme.example/acme/order/7",
        };
        assert_eq!(
            serde_json::to_string(&kid_header).expect("serialize kid header"),
            r#"{"alg":"ES256","kid":"https://acme.example/acme/acct/1","nonce":"nonce-2","url":"https://acme.example/acme/order/7"}"#,
        );
    }
}
