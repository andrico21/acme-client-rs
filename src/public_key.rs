//! Tell whether a certificate, a CSR and a private key belong together.

use core::str;
use std::path::Path;

use anyhow::{Context as _, Result};
use rcgen::PublicKeyData as _;
use tokio::fs;
use x509_parser::prelude::{FromDer as _, X509Certificate, X509CertificationRequest};
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::csr::decrypt_private_key;
use crate::password::is_encrypted_pem;

/// A public key: its algorithm and its bits. Algorithm parameters are left
/// out, because a CA may encode them differently.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PublicKey {
    /// The object identifier of the algorithm.
    algorithm: String,
    /// The key itself.
    bits: Vec<u8>,
}

impl From<&SubjectPublicKeyInfo<'_>> for PublicKey {
    fn from(info: &SubjectPublicKeyInfo<'_>) -> Self {
        Self {
            algorithm: info.algorithm.algorithm.to_id_string(),
            bits: info.subject_public_key.data.to_vec(),
        }
    }
}

/// The public key of the first certificate in `pem`.
///
/// # Errors
///
/// Fails if `pem` does not start with a certificate (other text before it is
/// allowed) or that certificate cannot be parsed.
pub(crate) fn of_certificate(pem: &str) -> Result<PublicKey> {
    let block = pem::parse(pem).context("it holds no PEM data")?;
    anyhow::ensure!(
        block.tag() == "CERTIFICATE",
        "it holds a PEM block of the type {:?}",
        block.tag()
    );
    let (_, cert) = X509Certificate::from_der(block.contents())
        .map_err(|error| anyhow::anyhow!("its first certificate is invalid: {error}"))?;
    Ok(PublicKey::from(cert.public_key()))
}

/// The DER encoding of the first certificate in `pem`. Skips everything before
/// it, such as a private key.
///
/// The result may be sent to the CA, so it is never anything but a certificate.
///
/// # Errors
///
/// Fails if there is no PEM block with the label `CERTIFICATE`, or if the first
/// one is not an X.509 certificate.
pub(crate) fn first_certificate(pem: &str) -> Result<Vec<u8>> {
    let block = pem
        .find("-----BEGIN CERTIFICATE-----")
        .and_then(|start| pem.get(start..))
        .context("it holds no PEM block of the type \"CERTIFICATE\"")
        .and_then(|rest| pem::parse(rest).context("its first certificate is not valid PEM"))?;
    let (rest, _) = X509Certificate::from_der(block.contents())
        .map_err(|error| anyhow::anyhow!("its first certificate is invalid: {error}"))?;
    anyhow::ensure!(
        rest.is_empty(),
        "there is other data after its first certificate"
    );
    Ok(block.into_contents())
}

/// Read a file and return its [`first_certificate`].
///
/// # Errors
///
/// Fails if the file cannot be read or has no valid certificate.
// cancel-safe: only reads.
pub(crate) async fn read_first_certificate(path: &Path) -> Result<Vec<u8>> {
    let pem = zeroize::Zeroizing::new(
        fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read certificate from {}", path.display()))?,
    );
    first_certificate(&pem).with_context(|| format!("no certificate found in {}", path.display()))
}

/// The public key that a CSR asks a certificate for.
///
/// # Errors
///
/// Fails if `csr_der` is not a CSR.
pub(crate) fn of_csr(csr_der: &[u8]) -> Result<PublicKey> {
    let (_, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|error| anyhow::anyhow!("failed to parse the CSR: {error}"))?;
    Ok(PublicKey::from(&csr.certification_request_info.subject_pki))
}

/// The public key of the private key in `pem`, decrypted with `password` if
/// it is encrypted.
///
/// # Errors
///
/// Fails if the key is encrypted and `password` is missing or wrong, or if
/// the key is not PKCS#8 or its type is not supported.
pub(crate) fn of_private_key(pem: &str, password: Option<&str>) -> Result<PublicKey> {
    let pair = if is_encrypted_pem(pem) {
        let given = password.context("it is encrypted and no key password was given")?;
        rcgen::KeyPair::try_from(decrypt_private_key(pem, given)?.as_bytes())
    } else {
        rcgen::KeyPair::from_pem(pem)
    }
    .context("it is not a PKCS#8 key of a supported type")?;
    let der = pair.subject_public_key_info();
    let (_, info) = SubjectPublicKeyInfo::from_der(&der)
        .map_err(|error| anyhow::anyhow!("failed to parse its public key: {error}"))?;
    Ok(PublicKey::from(&info))
}

/// Whether `content` is what an interrupted write leaves of a certificate
/// file: nothing, or certificates of which the last one has no end.
///
/// A power loss can also leave a file of the right size that is all zeros.
pub(crate) fn is_cut_off(content: &[u8]) -> bool {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if content
        .iter()
        .all(|byte| *byte == 0 || byte.is_ascii_whitespace())
    {
        return true;
    }
    let Ok(text) = str::from_utf8(content) else {
        return false;
    };
    let rest = text
        .rsplit_once(END)
        .map_or(text, |(_, after)| after)
        .trim();
    rest.contains(BEGIN) || (!rest.is_empty() && BEGIN.starts_with(rest))
}

/// Check a downloaded certificate before any file is replaced with it.
///
/// `expected` is the key of the CSR, if this process sent it.
///
/// # Errors
///
/// Fails if `pem` holds no valid certificate, if its last certificate is cut
/// off, or if the first one is not for the key `expected`.
pub(crate) fn check_download(pem: &str, expected: Option<&PublicKey>) -> Result<()> {
    let key = of_certificate(pem)
        .context("the CA did not answer with a valid certificate, so no file was changed")?;
    anyhow::ensure!(
        !is_cut_off(pem.as_bytes()),
        "the CA did not answer with a complete certificate, so no file was changed"
    );
    anyhow::ensure!(
        expected.is_none_or(|wanted| *wanted == key),
        "the CA answered with a certificate for another key, so no file was changed"
    );
    Ok(())
}
