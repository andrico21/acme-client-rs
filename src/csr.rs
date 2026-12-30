use anyhow::{Context as _, Result};
use core::net::IpAddr;
use pkcs8::pkcs5::pbes2::Parameters;
use std::fs;
use std::path::Path;

use crate::cli::CertKeyAlgorithm;

/// Generate a fresh CSR key pair (per `alg`) and a CSR over `domains`.
///
/// Returns `(csr_der, key_pem)` where `key_pem` is the freshly generated
/// PKCS#8-PEM-encoded private key (zeroized on drop).
///
/// # Errors
///
/// Fails if generating the key pair for `alg` fails, or if
/// [`build_csr_with_keypair`] rejects `domains` or cannot serialize the CSR.
pub(crate) fn generate_csr(
    domains: &[String],
    alg: CertKeyAlgorithm,
) -> Result<(Vec<u8>, zeroize::Zeroizing<String>)> {
    use rcgen::KeyPair;

    let key_pair = match alg {
        // Name the curve: `KeyPair::generate()` follows rcgen's default, which
        // changed from P-256 to P-384 in rcgen 0.14.12.
        CertKeyAlgorithm::EcP256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
        CertKeyAlgorithm::EcP384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384),
        CertKeyAlgorithm::Ed25519 => KeyPair::generate_for(&rcgen::PKCS_ED25519),
    }
    .context("failed to generate CSR key pair")?;
    build_csr_with_keypair(domains, &key_pair)
}

/// The CSR common name: the first DNS name that fits in 64 bytes.
///
/// Boulder rejects a CSR with an IP address in the common name, and RFC 5280
/// limits it to 64 characters. `None` means an empty subject, which is valid
/// because every name is also in the SAN extension.
fn csr_common_name(domains: &[String]) -> Option<&str> {
    domains
        .iter()
        .map(String::as_str)
        .find(|name| name.len() <= 64 && name.parse::<IpAddr>().is_err())
}

/// Build a CSR over `domains` using the supplied `key_pair`.
///
/// Used by both the fresh-keygen path ([`generate_csr`]) and the
/// `--reuse-key` path. Returns the CSR DER and a re-serialized PEM of
/// the key (zeroized on drop) — the PEM round-trip lets the caller use
/// the same downstream write/encrypt/copy logic regardless of where the
/// key came from.
///
/// # Errors
///
/// Fails if `domains` is empty, if any entry is neither a valid IP address nor
/// ASCII (rcgen stores non-IP entries as `IA5String` SANs and does not validate
/// DNS syntax), or if signing and serializing the CSR fails.
pub(crate) fn build_csr_with_keypair(
    domains: &[String],
    key_pair: &rcgen::KeyPair,
) -> Result<(Vec<u8>, zeroize::Zeroizing<String>)> {
    use rcgen::{CertificateParams, DistinguishedName, DnType};

    anyhow::ensure!(!domains.is_empty(), "CSR requires at least one domain");
    let mut params =
        CertificateParams::new(domains.to_vec()).context("failed to create CSR parameters")?;
    let mut dn = DistinguishedName::new();
    if let Some(common_name) = csr_common_name(domains) {
        dn.push(DnType::CommonName, common_name);
    }
    params.distinguished_name = dn;
    let key_pem = zeroize::Zeroizing::new(key_pair.serialize_pem());
    let csr = params
        .serialize_request(key_pair)
        .context("failed to serialize CSR")?;
    Ok((csr.der().to_vec(), key_pem))
}

/// Load a CSR key pair from an unencrypted PKCS#8 PEM file on disk.
///
/// RFC 8555 §11.1 places no constraints on certificate key freshness,
/// so reusing an on-disk key across renewals is conformant. Encrypted
/// source keys are rejected — the CSR key is intentionally never
/// decrypted on the fly. `rcgen::KeyPair::from_pem` auto-detects the
/// algorithm from the PKCS#8 OID, so `--cert-key-algorithm` is not
/// consulted on this path.
///
/// # Errors
///
/// Fails if `path` cannot be read (I/O error or non-UTF-8 content), if the
/// file text contains `ENCRYPTED PRIVATE KEY`, or if rcgen cannot parse the
/// PEM contents as a key it supports: the ring backend accepts only
/// unencrypted PKCS#8 DER (Ed25519, ECDSA P-256/P-384, or RSA) and rejects
/// PKCS#1 and SEC1 blocks.
pub(crate) fn load_keypair_from_pem_file(path: &Path) -> Result<rcgen::KeyPair> {
    let pem = zeroize::Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("failed to read --reuse-key file: {}", path.display()))?,
    );
    if pem.contains("ENCRYPTED PRIVATE KEY") {
        anyhow::bail!(
            "--reuse-key file {} contains an encrypted PKCS#8 key; \
             decrypt it out-of-band first (CSR keys cannot be decrypted on the fly)",
            path.display(),
        );
    }
    rcgen::KeyPair::from_pem(&pem)
        .with_context(|| format!("failed to parse --reuse-key PEM at {}", path.display()))
}

/// Decodes the first PEM block in `pem_data` to its raw DER contents.
///
/// The PEM label is not checked and text outside the block is ignored, so a
/// block of the wrong type is decoded too; callers that need a certificate
/// parse the returned DER themselves (the revoke path forwards it to the CA
/// unparsed).
///
/// # Errors
///
/// Fails if `pem_data` has no complete BEGIN/END block, an empty or mismatched
/// begin/end tag, a malformed header line (one without `:`), or a base64 body
/// that does not decode.
pub(crate) fn pem_to_der(pem_data: &str) -> Result<Vec<u8>> {
    let parsed = pem::parse(pem_data).context("failed to parse PEM data")?;
    Ok(parsed.contents().to_vec())
}

/// Encrypts an unencrypted PKCS#8 private key PEM with `password`.
///
/// The result is an `ENCRYPTED PRIVATE KEY` PEM using PBES2 with scrypt
/// (`log_n = 14`, i.e. `N = 16384`, `r = 8`, `p = 1`) and AES-256-CBC, with
/// random 16-byte salt and IV values. `password` is used as raw bytes.
///
/// # Errors
///
/// Fails if `key_pem` cannot be parsed as PEM, its contents are not a PKCS#8
/// `PrivateKeyInfo`, or PBES2 scrypt/AES-256-CBC encryption fails.
pub(crate) fn encrypt_private_key(key_pem: &str, password: &str) -> Result<String> {
    use rand_core::Rng as _;

    let parsed = pem::parse(key_pem).context("failed to parse private key PEM")?;
    let pk_info = pkcs8::PrivateKeyInfoRef::try_from(parsed.contents())
        .map_err(|error| anyhow::anyhow!("failed to parse PKCS#8 private key: {error}"))?;

    // Use log_n=14 (N=16384) for OpenSSL CLI compatibility.
    // Default log_n=17 (N=131072) requires ~128 MB which exceeds OpenSSL's 32 MB scrypt limit.
    let scrypt_params = scrypt::Params::new(14, 8, 1)
        .map_err(|error| anyhow::anyhow!("invalid scrypt parameters: {error}"))?;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut salt = [0_u8; 16];
    rng.fill_bytes(&mut salt);
    let mut iv = [0_u8; 16];
    rng.fill_bytes(&mut iv);
    let pbes2_params = Parameters::generate_scrypt_aes256cbc(scrypt_params, &salt, iv)
        .map_err(|error| anyhow::anyhow!("failed to build PBES2 parameters: {error}"))?;

    let encrypted_doc = pk_info
        .encrypt_with_params(pbes2_params, password.as_bytes())
        .map_err(|error| anyhow::anyhow!("failed to encrypt private key: {error}"))?;
    Ok(pem::encode(&pem::Pem::new(
        "ENCRYPTED PRIVATE KEY",
        encrypted_doc.as_bytes().to_vec(),
    )))
}

/// Decrypts an `ENCRYPTED PRIVATE KEY` PEM. The result is erased on drop.
///
/// # Errors
///
/// Fails if `key_pem` is not an encrypted PKCS#8 key, its encryption is not
/// supported, or `password` is wrong.
pub(crate) fn decrypt_private_key(key_pem: &str, password: &str) -> Result<pkcs8::SecretDocument> {
    let parsed = pem::parse(key_pem).context("failed to parse encrypted private key PEM")?;
    pkcs8::EncryptedPrivateKeyInfoRef::try_from(parsed.contents())
        .map_err(|error| anyhow::anyhow!("failed to parse encrypted PKCS#8: {error}"))?
        .decrypt(password.as_bytes())
        .map_err(|_reason| anyhow::anyhow!("failed to decrypt the key (wrong password?)"))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "a test fails by panicking"
    )]

    use super::*;

    fn csr_spki(csr_der: &[u8]) -> Vec<u8> {
        use x509_parser::prelude::*;
        let (_, csr) = X509CertificationRequest::from_der(csr_der).expect("parse CSR DER");
        csr.certification_request_info.subject_pki.raw.to_vec()
    }

    #[test]
    fn reuse_key_round_trip_keeps_same_csr_pubkey() -> Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        let kp = rcgen::KeyPair::generate().context("generate keypair")?;
        fs::write(tmp.path(), kp.serialize_pem())?;

        let domains = vec!["example.com".to_owned()];

        let kp_a = load_keypair_from_pem_file(tmp.path())?;
        let (csr_a, _) = build_csr_with_keypair(&domains, &kp_a)?;

        let kp_b = load_keypair_from_pem_file(tmp.path())?;
        let (csr_b, _) = build_csr_with_keypair(&domains, &kp_b)?;

        assert_eq!(
            csr_spki(&csr_a),
            csr_spki(&csr_b),
            "two loads of the same --reuse-key file must yield identical CSR pubkeys"
        );

        let (csr_fresh, _) = generate_csr(&domains, CertKeyAlgorithm::EcP256)?;
        assert_ne!(
            csr_spki(&csr_a),
            csr_spki(&csr_fresh),
            "fresh generate_csr must produce a different pubkey from the reused key"
        );
        Ok(())
    }

    /// Common names in the CSR subject, and the number of SAN entries.
    fn csr_names(domains: &[&str]) -> Result<(Vec<String>, usize)> {
        use x509_parser::prelude::*;

        let owned: Vec<String> = domains.iter().map(|domain| (*domain).to_owned()).collect();
        let (der, _) = generate_csr(&owned, CertKeyAlgorithm::EcP384)?;
        let (_, csr) = X509CertificationRequest::from_der(&der)
            .map_err(|error| anyhow::anyhow!("parse CSR: {error}"))?;
        let common_names = csr
            .certification_request_info
            .subject
            .iter_common_name()
            .map(|cn| cn.as_str().expect("CN is a string").to_owned())
            .collect();
        let san_count = csr
            .requested_extensions()
            .into_iter()
            .flatten()
            .map(|ext| {
                if let ParsedExtension::SubjectAlternativeName(san) = ext {
                    san.general_names.len()
                } else {
                    0
                }
            })
            .sum();
        Ok((common_names, san_count))
    }

    #[test]
    fn csr_dns_name_stays_the_common_name() -> Result<()> {
        let (cn, sans) = csr_names(&["example.com", "www.example.com"])?;
        assert_eq!(cn, ["example.com"]);
        assert_eq!(sans, 2);
        Ok(())
    }

    #[test]
    fn csr_ip_only_has_empty_subject() -> Result<()> {
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let (cn, sans) = csr_names(&[ip])?;
            assert!(cn.is_empty(), "{ip} must not be a common name: {cn:?}");
            assert_eq!(sans, 1, "{ip} must stay in the SAN extension");
        }
        Ok(())
    }

    #[test]
    fn csr_ip_then_dns_uses_dns_cn() -> Result<()> {
        let (cn, sans) = csr_names(&["192.0.2.1", "example.com"])?;
        assert_eq!(cn, ["example.com"]);
        assert_eq!(sans, 2);
        Ok(())
    }

    /// RFC 5280 limits a common name to 64 characters.
    #[test]
    fn csr_long_first_name_skipped() -> Result<()> {
        let longest = format!("{}.example.com", "a".repeat(52));
        assert_eq!(longest.len(), 64);
        assert_eq!(csr_names(&[&longest])?.0, [longest.as_str()]);

        let too_long = format!("{}.example.com", "a".repeat(53));
        let (cn, sans) = csr_names(&[&too_long])?;
        assert!(cn.is_empty(), "65 bytes do not fit in a CN: {cn:?}");
        assert_eq!(sans, 1);
        Ok(())
    }

    /// rcgen's own default curve changed between two patch releases, so the
    /// requested algorithm must be checked in the CSR itself.
    #[test]
    fn cert_key_curve_matches_option() -> Result<()> {
        use x509_parser::prelude::*;

        const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
        for (alg, key_oid, curve_oid) in [
            (
                CertKeyAlgorithm::EcP256,
                EC_PUBLIC_KEY,
                Some("1.2.840.10045.3.1.7"),
            ),
            (
                CertKeyAlgorithm::EcP384,
                EC_PUBLIC_KEY,
                Some("1.3.132.0.34"),
            ),
            (CertKeyAlgorithm::Ed25519, "1.3.101.112", None),
        ] {
            let (der, _) = generate_csr(&["example.com".to_owned()], alg)?;
            let (_, csr) = X509CertificationRequest::from_der(&der)
                .map_err(|error| anyhow::anyhow!("parse CSR: {error}"))?;
            let key_alg = &csr.certification_request_info.subject_pki.algorithm;
            let curve = key_alg
                .parameters
                .as_ref()
                .and_then(|parameter| parameter.as_oid().ok())
                .map(|oid| oid.to_id_string());
            assert_eq!(key_alg.algorithm.to_id_string(), key_oid, "{alg}: key type");
            assert_eq!(curve.as_deref(), curve_oid, "{alg}: curve");
        }
        Ok(())
    }

    #[test]
    fn reuse_key_rejects_encrypted_pkcs8() -> Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        let fake_encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
            MIIBHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQI...\n\
            -----END ENCRYPTED PRIVATE KEY-----\n";
        fs::write(tmp.path(), fake_encrypted)?;

        let err = load_keypair_from_pem_file(tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("encrypted PKCS#8"),
            "expected encrypted-key rejection, got: {err}"
        );
        Ok(())
    }
}
