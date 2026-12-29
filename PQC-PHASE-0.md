# Phase 0: task file

The bug fixes of Phase 0 in [`PQC-PLAN.md`](PQC-PLAN.md), as 12 small tasks. The plan explains why; this file says exactly what to do. Every patch and every expected result below comes from a real run on commit `53302d2`.

**Not part of this file:** anything about ML-DSA, Merkle Tree Certificates or `--require-pq-tls` (Phases 1 to 5).

## Rules

1. Do the tasks **in order**, one commit per task (Task 0 has none). Run each command block as it is. If your own instructions require a trailer such as `Co-Authored-By`, add it to the commit messages.
2. **See the test fail first.** Go on only if it fails for the reason shown. File names, line numbers and process ids may differ. Test results also end with counts such as `3 ignored; 0 measured`, which are left out here.
3. **Never** change a test, an expected result or a lint setting to make a check pass. Never use `--force`, `--no-verify` or `git add -A`.
4. Change only what the patches change. If you notice another problem, write it in your report.
5. Do not push, tag, publish or change the version. The maintainer does that.
6. The patches pass the lints this repository uses today. They do **not** meet the stricter lint profile of the [universal Rust guidelines](https://github.com/andrico21/rust-guidelines) everywhere. That gap is known, and a separate migration closes it. Do not fix it here.

**One known exception.** Older tests that start hook scripts sometimes fail, with or without this change, because of a race between tests ("Text file busy"). Their names start with `cleanup::tests::` or `handlers::hooks::tests::`.
If `check` fails **only** in such tests, run it again, at most twice, and mention it in your report. If it still fails, stop.

**Stop and report**, without trying your own fix, if:
- a patch does not apply;
- a test passes where this file says it fails, or fails for another reason;
- a check fails after the "fix" step;
- a command needs something that is not installed.

In the report, give the task number, the command and its last 30 lines of output.

**To undo a step** that is not committed yet: `bash .git/p0.sh undo <patch>`, latest patch first. To undo a finished task: `git revert <commit>`, latest task first.

## Task 0: prepare

You need Rust 1.101 or newer with `rustfmt` and `clippy`, a C compiler, Python 3 and about 6 GB of free disk space. Podman is needed only for the final check.

**Step 1: check the starting point.** This must print `BASELINE OK`. If it does not, the code has changed since this file was written: stop.

```sh
git diff --quiet 53302d2 -- src tests .github Cargo.toml Cargo.lock README.md README.RUS.md README-IMAGE.md CHANGELOG.md acme-client-rs.toml.example && echo 'BASELINE OK'
```

**Step 2: create a branch and the helper script.** The helper lives in `.git/`, so it is never committed. It copies a patch out of this file, which avoids typing mistakes.

```sh
git switch -c fix/phase-0
cat > .git/p0.sh <<'HELPER'
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
patch_text() {
  awk -v want="<!-- patch: $1 -->" '
    $0 == want { found = 1; next }
    found && /^~~~~/ { if (inside) exit; inside = 1; next }
    found && inside { print }' PQC-PHASE-0.md
}
case "$1" in
  apply|undo)
    [ -n "$(patch_text "$2")" ] || { echo "no patch named $2"; exit 1; }
    if [ "$1" = apply ]; then patch_text "$2" | git apply --index -
    else patch_text "$2" | git apply --index -R -; fi
    echo "$1 $2: OK" ;;
  check)
    git diff --quiet -- src tests .github Cargo.toml Cargo.lock ||
      { echo 'there are changes that no patch made'; exit 1; }
    cargo fmt --all -- --check
    cargo clippy --quiet --locked --all-targets --all-features -- -D warnings
    cargo test --locked >target/p0-test.log 2>&1 ||
      { tail -n 30 target/p0-test.log; echo 'TESTS FAILED'; exit 1; }
    grep '^test result' target/p0-test.log
    cargo build --quiet --locked
    ACME_BIN=target/debug/acme-client-rs python3 tests/lint-docs.py
    echo 'ALL CHECKS PASSED' ;;
  *) echo 'usage: p0.sh apply|undo <patch> | check'; exit 1 ;;
esac
HELPER
bash .git/p0.sh check
```

**Expected:** `247 passed; 0 failed`, then `ALL CHECKS PASSED`.

---


## Task 1: `ec-p256` must create P-256 keys

Plan: 0d. Files: `src/csr.rs`.

rcgen's own default changed from P-256 to P-384 in 0.14.12, and the code relied on that default. Name the curve instead.

**Step 1: add the test.**

<!-- patch: T1-red -->
~~~~diff
diff --git a/src/csr.rs b/src/csr.rs
index 7999ce5..dc285e9 100644
--- a/src/csr.rs
+++ b/src/csr.rs
@@ -149,6 +149,40 @@ mod tests {
         Ok(())
     }
 
+    /// rcgen's own default curve changed between two patch releases, so the
+    /// requested algorithm must be checked in the CSR itself.
+    #[test]
+    fn cert_key_curve_matches_option() -> Result<()> {
+        use x509_parser::prelude::*;
+
+        const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
+        for (alg, key_oid, curve_oid) in [
+            (
+                CertKeyAlgorithm::EcP256,
+                EC_PUBLIC_KEY,
+                Some("1.2.840.10045.3.1.7"),
+            ),
+            (
+                CertKeyAlgorithm::EcP384,
+                EC_PUBLIC_KEY,
+                Some("1.3.132.0.34"),
+            ),
+            (CertKeyAlgorithm::Ed25519, "1.3.101.112", None),
+        ] {
+            let (der, _) = generate_csr(&["example.com".to_owned()], alg)?;
+            let (_, csr) = X509CertificationRequest::from_der(&der).expect("parse CSR DER");
+            let key_alg = &csr.certification_request_info.subject_pki.algorithm;
+            let curve = key_alg
+                .parameters
+                .as_ref()
+                .and_then(|p| p.as_oid().ok())
+                .map(|oid| oid.to_id_string());
+            assert_eq!(key_alg.algorithm.to_id_string(), key_oid, "{alg}: key type");
+            assert_eq!(curve.as_deref(), curve_oid, "{alg}: curve");
+        }
+        Ok(())
+    }
+
     #[test]
     fn reuse_key_rejects_encrypted_pkcs8() -> Result<()> {
         let tmp = tempfile::NamedTempFile::new()?;
~~~~

```sh
bash .git/p0.sh apply T1-red
cargo test --locked cert_key_curve 2>&1 | tail -n 14
```

**Expected: it FAILS**, with this in the output:

```text
assertion `left == right` failed: ec-p256: curve
  left: Some("1.3.132.0.34")
 right: Some("1.2.840.10045.3.1.7")
test result: FAILED. 0 passed; 1 failed
```


**Step 2: fix the code.**

<!-- patch: T1-green -->
~~~~diff
diff --git a/src/csr.rs b/src/csr.rs
index dc285e9..1537bf8 100644
--- a/src/csr.rs
+++ b/src/csr.rs
@@ -13,7 +13,9 @@ pub(crate) fn generate_csr(
     use rcgen::KeyPair;
 
     let key_pair = match alg {
-        CertKeyAlgorithm::EcP256 => KeyPair::generate(),
+        // Name the curve: `KeyPair::generate()` follows rcgen's default, which
+        // changed from P-256 to P-384 in rcgen 0.14.12.
+        CertKeyAlgorithm::EcP256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256),
         CertKeyAlgorithm::EcP384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384),
         CertKeyAlgorithm::Ed25519 => KeyPair::generate_for(&rcgen::PKCS_ED25519),
     }
~~~~

```sh
bash .git/p0.sh apply T1-green
cargo test --locked csr:: 2>&1 | tail -n 5
```

**Expected: it PASSES**, `3 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `248 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: create P-256 keys for ec-p256' && git log --oneline -1
```

---

## Task 2: No IP address or over-long name in the common name

Plan: 0c. Files: `src/csr.rs`.

The first name always became the CSR common name. Let's Encrypt rejects an IP address there, and the field holds at most 64 characters. All names stay in the SAN extension.

**Step 1: add the tests.**

<!-- patch: T2-red -->
~~~~diff
diff --git a/src/csr.rs b/src/csr.rs
index 1537bf8..4f4a9b7 100644
--- a/src/csr.rs
+++ b/src/csr.rs
@@ -151,6 +151,74 @@ mod tests {
         Ok(())
     }
 
+    /// Common names in the CSR subject, and the number of SAN entries.
+    fn csr_names(domains: &[&str]) -> Result<(Vec<String>, usize)> {
+        use x509_parser::prelude::*;
+
+        let domains: Vec<String> = domains.iter().map(|d| (*d).to_owned()).collect();
+        let (der, _) = generate_csr(&domains, CertKeyAlgorithm::EcP384)?;
+        let (_, csr) = X509CertificationRequest::from_der(&der).expect("parse CSR DER");
+        let common_names = csr
+            .certification_request_info
+            .subject
+            .iter_common_name()
+            .map(|cn| cn.as_str().expect("CN is a string").to_owned())
+            .collect();
+        let san_count = csr
+            .requested_extensions()
+            .into_iter()
+            .flatten()
+            .map(|ext| {
+                if let ParsedExtension::SubjectAlternativeName(san) = ext {
+                    san.general_names.len()
+                } else {
+                    0
+                }
+            })
+            .sum();
+        Ok((common_names, san_count))
+    }
+
+    #[test]
+    fn csr_dns_name_stays_the_common_name() -> Result<()> {
+        let (cn, sans) = csr_names(&["example.com", "www.example.com"])?;
+        assert_eq!(cn, ["example.com"]);
+        assert_eq!(sans, 2);
+        Ok(())
+    }
+
+    #[test]
+    fn csr_ip_only_has_empty_subject() -> Result<()> {
+        for ip in ["192.0.2.1", "2001:db8::1"] {
+            let (cn, sans) = csr_names(&[ip])?;
+            assert!(cn.is_empty(), "{ip} must not be a common name: {cn:?}");
+            assert_eq!(sans, 1, "{ip} must stay in the SAN extension");
+        }
+        Ok(())
+    }
+
+    #[test]
+    fn csr_ip_then_dns_uses_dns_cn() -> Result<()> {
+        let (cn, sans) = csr_names(&["192.0.2.1", "example.com"])?;
+        assert_eq!(cn, ["example.com"]);
+        assert_eq!(sans, 2);
+        Ok(())
+    }
+
+    /// RFC 5280 limits a common name to 64 characters.
+    #[test]
+    fn csr_long_first_name_skipped() -> Result<()> {
+        let longest = format!("{}.example.com", "a".repeat(52));
+        assert_eq!(longest.len(), 64);
+        assert_eq!(csr_names(&[&longest])?.0, [longest.as_str()]);
+
+        let too_long = format!("{}.example.com", "a".repeat(53));
+        let (cn, sans) = csr_names(&[&too_long])?;
+        assert!(cn.is_empty(), "65 bytes do not fit in a CN: {cn:?}");
+        assert_eq!(sans, 1);
+        Ok(())
+    }
+
     /// rcgen's own default curve changed between two patch releases, so the
     /// requested algorithm must be checked in the CSR itself.
     #[test]
~~~~

```sh
bash .git/p0.sh apply T2-red
cargo test --locked csr_ 2>&1 | tail -n 32
```

**Expected: it FAILS**, with this in the output:

```text
192.0.2.1 must not be a common name: ["192.0.2.1"]
test result: FAILED. 2 passed; 3 failed
```


**Step 2: fix the code.**

<!-- patch: T2-green -->
~~~~diff
diff --git a/src/csr.rs b/src/csr.rs
index 4f4a9b7..cc8930d 100644
--- a/src/csr.rs
+++ b/src/csr.rs
@@ -23,6 +23,18 @@ pub(crate) fn generate_csr(
     build_csr_with_keypair(domains, &key_pair)
 }
 
+/// The CSR common name: the first DNS name that fits in 64 bytes.
+///
+/// Boulder rejects a CSR with an IP address in the common name, and RFC 5280
+/// limits it to 64 characters. `None` means an empty subject, which is valid
+/// because every name is also in the SAN extension.
+fn csr_common_name(domains: &[String]) -> Option<&str> {
+    domains
+        .iter()
+        .map(String::as_str)
+        .find(|name| name.len() <= 64 && name.parse::<std::net::IpAddr>().is_err())
+}
+
 /// Build a CSR over `domains` using the supplied `key_pair`.
 ///
 /// Used by both the fresh-keygen path ([`generate_csr`]) and the
@@ -36,14 +48,13 @@ pub(crate) fn build_csr_with_keypair(
 ) -> Result<(Vec<u8>, zeroize::Zeroizing<String>)> {
     use rcgen::{CertificateParams, DistinguishedName, DnType};
 
-    let common_name = domains
-        .first()
-        .context("CSR requires at least one domain")?
-        .clone();
+    anyhow::ensure!(!domains.is_empty(), "CSR requires at least one domain");
     let mut params =
         CertificateParams::new(domains.to_vec()).context("failed to create CSR parameters")?;
     let mut dn = DistinguishedName::new();
-    dn.push(DnType::CommonName, common_name);
+    if let Some(common_name) = csr_common_name(domains) {
+        dn.push(DnType::CommonName, common_name);
+    }
     params.distinguished_name = dn;
     let key_pem = zeroize::Zeroizing::new(key_pair.serialize_pem());
     let csr = params
~~~~

```sh
bash .git/p0.sh apply T2-green
cargo test --locked csr 2>&1 | tail -n 5
```

**Expected: it PASSES**, `7 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `252 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: keep IP addresses and long names out of the CSR common name' && git log --oneline -1
```

`csr_dns_name_stays_the_common_name` passes from the start: it guards today's behaviour.

---

## Task 3: Accept a directory without `revokeCert`

Plan: 0e. Files: `src/types.rs`, `src/client/acme.rs`.

`revokeCert` was a required field, so the client could not talk to a CA that offers no revocation. Only `revoke-cert` needs it.

**Step 1: add the test.**

<!-- patch: T3-red -->
~~~~diff
diff --git a/src/client/acme.rs b/src/client/acme.rs
index 1359e8d..ebf9521 100644
--- a/src/client/acme.rs
+++ b/src/client/acme.rs
@@ -966,6 +966,44 @@ mod regression_tests {
         ]
     }
 
+    /// Some CAs offer no revocation, so their directory has no `revokeCert`.
+    #[tokio::test]
+    async fn directory_without_revoke_cert() -> Result<()> {
+        let listener = TcpListener::bind("127.0.0.1:0").await?;
+        let port = listener.local_addr()?.port();
+        let mut routes = account_routes(port, false);
+        let mut directory: serde_json::Value =
+            serde_json::from_slice(&directory_json(port, false))?;
+        directory
+            .as_object_mut()
+            .ok_or_else(|| anyhow!("directory is an object"))?
+            .remove("revokeCert");
+        routes
+            .first_mut()
+            .ok_or_else(|| anyhow!("directory route"))?
+            .body = serde_json::to_vec(&directory)?;
+        let captured = spawn_mock(listener, routes);
+
+        let mut client = build_client(port).await?;
+        client.create_account(None, true, None).await?;
+        let requests_before = collect_captured(&captured)?.len();
+        let err = client
+            .revoke_certificate(b"any", None)
+            .await
+            .err()
+            .ok_or_else(|| anyhow!("revocation must fail"))?;
+        assert!(
+            format!("{err:#}").contains("does not offer certificate revocation"),
+            "{err:#}"
+        );
+        assert_eq!(
+            collect_captured(&captured)?.len(),
+            requests_before,
+            "no request may be sent"
+        );
+        Ok(())
+    }
+
     // ── T1 ──────────────────────────────────────────────────────────────
     #[tokio::test]
     async fn create_account_signs_with_jwk_even_when_account_url_set() -> Result<()> {
~~~~

```sh
bash .git/p0.sh apply T3-red
cargo test --locked directory_without 2>&1 | tail -n 14
```

**Expected: it FAILS**, with this in the output:

```text
1: missing field `revokeCert`
test result: FAILED. 0 passed; 1 failed
```


**Step 2: fix the code.**

<!-- patch: T3-green -->
~~~~diff
diff --git a/src/client/acme.rs b/src/client/acme.rs
index ebf9521..db92fd9 100644
--- a/src/client/acme.rs
+++ b/src/client/acme.rs
@@ -307,7 +307,6 @@ impl AcmeClient {
             ("newNonce", directory.new_nonce.as_str()),
             ("newAccount", directory.new_account.as_str()),
             ("newOrder", directory.new_order.as_str()),
-            ("revokeCert", directory.revoke_cert.as_str()),
             ("keyChange", directory.key_change.as_str()),
         ] {
             validate_acme_url(url, tls, network)
@@ -317,6 +316,10 @@ impl AcmeClient {
             validate_acme_url(u.as_str(), tls, network)
                 .with_context(|| "ACME directory advertises invalid newAuthz URL".to_owned())?;
         }
+        if let Some(u) = directory.revoke_cert.as_ref() {
+            validate_acme_url(u.as_str(), tls, network)
+                .with_context(|| "ACME directory advertises invalid revokeCert URL".to_owned())?;
+        }
         if let Some(u) = directory.renewal_info.as_ref() {
             validate_acme_url(u.as_str(), tls, network)
                 .with_context(|| "ACME directory advertises invalid renewalInfo URL".to_owned())?;
@@ -741,6 +744,10 @@ impl AcmeClient {
         cert_der: &[u8],
         reason: Option<u8>,
     ) -> Result<()> {
+        let revoke_url = self.directory.revoke_cert.as_ref().context(
+            "this ACME server does not offer certificate revocation \
+             (its directory has no revokeCert URL)",
+        )?;
         info!("Revoking certificate");
         let payload = serde_json::to_string(&RevokeCertRequest {
             certificate: URL_SAFE_NO_PAD.encode(cert_der),
@@ -748,11 +755,7 @@ impl AcmeClient {
         })?;
         let resp = self
             .transport
-            .signed_request(
-                &self.directory.revoke_cert,
-                &self.directory.new_nonce,
-                &payload,
-            )
+            .signed_request(revoke_url, &self.directory.new_nonce, &payload)
             .await?;
         resp.ensure_success()?;
         Ok(())
diff --git a/src/types.rs b/src/types.rs
index 0fbf8b2..9098ef8 100644
--- a/src/types.rs
+++ b/src/types.rs
@@ -97,7 +97,8 @@ pub(crate) struct Directory {
     pub new_account: url::Url,
     pub new_order: url::Url,
     pub new_authz: Option<url::Url>,
-    pub revoke_cert: url::Url,
+    /// Absent when the CA offers no revocation.
+    pub revoke_cert: Option<url::Url>,
     pub key_change: url::Url,
     pub renewal_info: Option<url::Url>,
     pub meta: Option<DirectoryMeta>,
~~~~

```sh
bash .git/p0.sh apply T3-green
cargo test --locked client:: 2>&1 | tail -n 5
```

**Expected: it PASSES**, `37 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `253 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: accept an ACME directory without revokeCert' && git log --oneline -1
```

---

## Task 4: a mock CA that can run a whole `run` command

Plan: 0b, "Extend `test_support.rs`". Files: `src/test_support.rs`, `src/handlers/run_flow/mod.rs`, new `src/handlers/run_flow/flow_tests.rs`.

Test code only, so there is no failing step: the four tests describe today's behaviour. Tasks 5 to 8 add their tests to `flow_tests.rs`.

**Step 1: add the harness.**

<!-- patch: T4 -->
~~~~diff
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
new file mode 100644
index 0000000..7646380
--- /dev/null
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -0,0 +1,280 @@
+//! Whole `run` flows against the in-process mock CA.
+//!
+//! The mock's authorization is already valid, so no challenge is served. It
+//! cannot sign the client's random key either, so `cert.pem` gets a fixed
+//! certificate that does not match `key.pem`; the Pebble suite checks the match.
+
+#![expect(clippy::expect_used, reason = "a test fails by panicking")]
+
+use std::path::{Path, PathBuf};
+use std::sync::{Arc, Mutex};
+
+use anyhow::{Context, Result};
+use base64::Engine;
+use base64::engine::general_purpose::URL_SAFE_NO_PAD;
+
+use super::cmd_run;
+use crate::cli::{Cli, Commands};
+use crate::test_support::{CapturedRequest, Route, collect_captured, spawn_mock};
+
+const OLD_KEY: &str = "old key, not a real one\n";
+
+/// A leaf for `example.com`, valid for 60 days, signed by a throwaway CA.
+/// ARI needs the Authority Key Identifier that this gives it.
+fn leaf_pem() -> Result<String> {
+    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
+
+    let algorithm = &rcgen::PKCS_ECDSA_P256_SHA256;
+    let mut ca = CertificateParams::new(Vec::<String>::new())?;
+    ca.distinguished_name
+        .push(DnType::CommonName, "Throwaway Test CA");
+    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
+    let issuer = Issuer::new(ca, KeyPair::generate_for(algorithm)?);
+
+    let mut leaf = CertificateParams::new(vec!["example.com".to_owned()])?;
+    leaf.use_authority_key_identifier_extension = true;
+    leaf.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(60);
+    Ok(leaf
+        .signed_by(&KeyPair::generate_for(algorithm)?, &issuer)?
+        .pem())
+}
+
+fn json_route(
+    method: &'static str,
+    path_prefix: &'static str,
+    status_line: &'static str,
+    location: Option<String>,
+    body: &serde_json::Value,
+) -> Route {
+    let mut extra_headers = vec![("content-type".to_owned(), "application/json".to_owned())];
+    extra_headers.extend(location.map(|url| ("Location".to_owned(), url)));
+    Route {
+        method,
+        path_prefix,
+        status_line,
+        extra_headers,
+        body: body.to_string().into_bytes(),
+    }
+}
+
+/// One mock CA, one temporary directory, and the command line to run.
+struct Flow {
+    tmp: tempfile::TempDir,
+    base: String,
+    /// The certificate the mock CA issues.
+    issued: String,
+    requests: Arc<Mutex<Vec<CapturedRequest>>>,
+}
+
+impl Flow {
+    async fn new() -> Result<Self> {
+        Self::with_order_errors(&[]).await
+    }
+
+    /// `newOrder` answers with these problem types first (HTTP 409), and only
+    /// then accepts an order.
+    async fn with_order_errors(problems: &[&str]) -> Result<Self> {
+        const OK: &str = "HTTP/1.1 200 OK";
+        const CREATED: &str = "HTTP/1.1 201 Created";
+        const CONFLICT: &str = "HTTP/1.1 409 Conflict";
+
+        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
+        let base = format!("http://{}", listener.local_addr()?);
+        let issued = leaf_pem()?;
+        let order = serde_json::json!({
+            "status": "valid",
+            "identifiers": [{ "type": "dns", "value": "example.com" }],
+            "authorizations": [format!("{base}/authz/1")],
+            "finalize": format!("{base}/finalize/1"),
+            "certificate": format!("{base}/cert/1"),
+        });
+
+        let mut routes = vec![
+            json_route(
+                "GET",
+                "/directory",
+                OK,
+                None,
+                &serde_json::json!({
+                    "newNonce": format!("{base}/new-nonce"),
+                    "newAccount": format!("{base}/new-account"),
+                    "newOrder": format!("{base}/new-order"),
+                    "revokeCert": format!("{base}/revoke-cert"),
+                    "keyChange": format!("{base}/key-change"),
+                    "renewalInfo": format!("{base}/renewal-info"),
+                }),
+            ),
+            json_route("HEAD", "/new-nonce", OK, None, &serde_json::json!("")),
+            json_route(
+                "GET",
+                "/renewal-info",
+                OK,
+                None,
+                &serde_json::json!({ "suggestedWindow": {
+                    "start": "2000-01-01T00:00:00Z", "end": "2000-01-02T00:00:00Z",
+                }}),
+            ),
+            json_route(
+                "POST",
+                "/new-account",
+                CREATED,
+                Some(format!("{base}/account/1")),
+                &serde_json::json!({ "status": "valid" }),
+            ),
+        ];
+        for problem in problems {
+            routes.push(json_route(
+                "POST",
+                "/new-order",
+                CONFLICT,
+                None,
+                &serde_json::json!({
+                    "type": format!("urn:ietf:params:acme:error:{problem}"),
+                    "detail": "refused by the mock CA",
+                }),
+            ));
+        }
+        routes.extend([
+            json_route(
+                "POST",
+                "/new-order",
+                CREATED,
+                Some(format!("{base}/order/1")),
+                &order,
+            ),
+            json_route(
+                "POST",
+                "/authz/1",
+                OK,
+                None,
+                &serde_json::json!({
+                    "status": "valid",
+                    "identifier": { "type": "dns", "value": "example.com" },
+                    "challenges": [],
+                }),
+            ),
+            json_route("POST", "/finalize/1", OK, None, &order),
+            Route {
+                method: "POST",
+                path_prefix: "/cert/1",
+                status_line: OK,
+                extra_headers: vec![],
+                body: issued.clone().into_bytes(),
+            },
+        ]);
+
+        let flow = Self {
+            tmp: tempfile::tempdir()?,
+            base,
+            issued,
+            requests: spawn_mock(listener, routes),
+        };
+        let account_key = crate::jws::AccountKey::generate(crate::jws::KeyAlgorithm::Es256)?;
+        std::fs::write(flow.path("account.key"), account_key.to_pkcs8_pem()?)?;
+        Ok(flow)
+    }
+
+    fn path(&self, name: &str) -> PathBuf {
+        self.tmp.path().join(name)
+    }
+
+    fn read(&self, name: &str) -> Result<String> {
+        std::fs::read_to_string(self.path(name)).with_context(|| format!("read {name}"))
+    }
+
+    /// `run` with `cert.pem` and `key.pem` as outputs.
+    async fn run(&self, extra: &[&str]) -> Result<()> {
+        self.run_to(&self.path("cert.pem"), &self.path("key.pem"), extra)
+            .await
+    }
+
+    async fn run_to(&self, cert: &Path, key: &Path, extra: &[&str]) -> Result<()> {
+        let mut argv = vec![
+            "acme-client-rs".to_owned(),
+            "--insecure".to_owned(),
+            "--silent".to_owned(),
+            "--directory".to_owned(),
+            format!("{}/directory", self.base),
+            "--account-key".to_owned(),
+            self.path("account.key").display().to_string(),
+            "run".to_owned(),
+            "--cert-output".to_owned(),
+            cert.display().to_string(),
+            "--key-output".to_owned(),
+            key.display().to_string(),
+        ];
+        argv.extend(extra.iter().map(|arg| (*arg).to_owned()));
+        argv.push("example.com".to_owned());
+
+        let cli = <Cli as clap::Parser>::try_parse_from(argv)?;
+        let Commands::Run(args) = &cli.command else {
+            anyhow::bail!("not a `run` command");
+        };
+        cmd_run(&cli, args, &crate::cleanup::CleanupRegistry::new()).await
+    }
+
+    /// The payload of every `newOrder` request, oldest first.
+    fn orders(&self) -> Result<Vec<serde_json::Value>> {
+        collect_captured(&self.requests)?
+            .iter()
+            .filter(|request| request.path == "/new-order")
+            .map(|request| {
+                let jws: serde_json::Value = serde_json::from_slice(&request.body)?;
+                let payload = jws
+                    .get("payload")
+                    .and_then(serde_json::Value::as_str)
+                    .context("JWS has a payload")?;
+                Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
+            })
+            .collect()
+    }
+}
+
+/// The error text of a run that must fail.
+fn error_of(result: Result<()>) -> String {
+    format!("{:#}", result.expect_err("the run must fail"))
+}
+
+// ── The harness itself, and behaviour that must not change ──────────────────
+
+#[tokio::test]
+async fn fresh_issue_writes_both_files() -> Result<()> {
+    let flow = Flow::new().await?;
+    flow.run(&[]).await?;
+    assert_eq!(flow.read("cert.pem")?, flow.issued);
+    assert!(flow.read("key.pem")?.contains("PRIVATE KEY"));
+    assert_eq!(flow.orders()?.len(), 1);
+    Ok(())
+}
+
+#[tokio::test]
+async fn fresh_issue_still_refuses_existing_key() -> Result<()> {
+    let flow = Flow::new().await?;
+    std::fs::write(flow.path("key.pem"), OLD_KEY)?;
+    let err = error_of(flow.run(&[]).await);
+    assert!(err.contains("private key already exists"), "{err}");
+    assert_eq!(flow.read("key.pem")?, OLD_KEY);
+    assert!(flow.orders()?.is_empty(), "no order may be placed");
+    Ok(())
+}
+
+#[tokio::test]
+async fn missing_output_dir_is_created() -> Result<()> {
+    let flow = Flow::new().await?;
+    let dir = flow.path("new/nested");
+    flow.run_to(&dir.join("cert.pem"), &dir.join("key.pem"), &[])
+        .await?;
+    assert_eq!(std::fs::read_to_string(dir.join("cert.pem"))?, flow.issued);
+    assert!(dir.join("key.pem").exists());
+    Ok(())
+}
+
+#[tokio::test]
+async fn mock_serves_same_route_in_sequence() -> Result<()> {
+    let flow = Flow::with_order_errors(&["serverInternal"]).await?;
+    let err = error_of(flow.run(&[]).await);
+    assert!(err.contains("refused by the mock CA"), "{err}");
+    flow.run(&[]).await?;
+    assert_eq!(flow.orders()?.len(), 2);
+    Ok(())
+}
diff --git a/src/handlers/run_flow/mod.rs b/src/handlers/run_flow/mod.rs
index 570562a..e45ac47 100644
--- a/src/handlers/run_flow/mod.rs
+++ b/src/handlers/run_flow/mod.rs
@@ -12,6 +12,8 @@
 mod account_step;
 mod authorize;
 mod finalize;
+#[cfg(test)]
+mod flow_tests;
 mod order_step;
 mod preauth;
 mod preflight;
diff --git a/src/test_support.rs b/src/test_support.rs
index 45a4824..eeaa89c 100644
--- a/src/test_support.rs
+++ b/src/test_support.rs
@@ -45,6 +45,10 @@ fn build_response(route: &Route, nonce: &str) -> Vec<u8> {
 
 /// Serve `routes` on `listener`, matching by method + path-prefix.
 ///
+/// Several routes with the same method and prefix form a sequence: the first
+/// request gets the first one, the next request the second, and so on. The
+/// last one then repeats.
+///
 /// Returns the shared capture log so a test can assert on what was requested.
 pub(crate) fn spawn_mock(
     listener: TcpListener,
@@ -134,18 +138,32 @@ async fn handle_connection(
     }
     body.truncate(content_length);
 
-    {
+    let first_match = routes
+        .iter()
+        .find(|r| r.method.eq_ignore_ascii_case(&method) && path.starts_with(r.path_prefix));
+    let earlier_hits = {
         let mut lock = captured.lock().map_err(|_| anyhow!("poisoned"))?;
+        let earlier_hits = first_match.map_or(0, |r| {
+            lock.iter()
+                .filter(|c| {
+                    c.method.eq_ignore_ascii_case(r.method) && c.path.starts_with(r.path_prefix)
+                })
+                .count()
+        });
         lock.push(CapturedRequest {
             method: method.clone(),
             path: path.clone(),
             body: body.clone(),
         });
-    }
-
-    let route = routes
+        earlier_hits
+    };
+    let sequence: Vec<&Route> = routes
         .iter()
-        .find(|r| r.method.eq_ignore_ascii_case(&method) && path.starts_with(r.path_prefix));
+        .filter(|r| {
+            first_match.is_some_and(|f| r.method == f.method && r.path_prefix == f.path_prefix)
+        })
+        .collect();
+    let route = sequence.get(earlier_hits).or(sequence.last()).copied();
     let response = match route {
         Some(r) => {
             let counter_value = {
~~~~

```sh
bash .git/p0.sh apply T4
cargo test --locked flow_tests 2>&1 | tail -n 8
```

**Expected: it PASSES**, `4 passed; 0 failed`.

Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `257 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'test: run whole issuance flows against the mock CA' && git log --oneline -1
```

---

## Task 5: A renewal replaces the key without `--force`

Plan: 0b. Files: `src/handlers/run_flow/{mod,finalize,preflight,flow_tests}.rs`.

A renewal ordered a certificate, then refused to overwrite the old key, and the new certificate was lost.

**Do not release Task 5 without Task 6.** On its own it would let a renewal overwrite the account key if `--key-output` points at it. Task 6 refuses that.

**Step 1: add the test.**

<!-- patch: T5-red -->
~~~~diff
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
index 7646380..35b5b19 100644
--- a/src/handlers/run_flow/flow_tests.rs
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -182,6 +182,14 @@ impl Flow {
         std::fs::read_to_string(self.path(name)).with_context(|| format!("read {name}"))
     }
 
+    /// Put an old certificate and key on disk and return the certificate.
+    fn write_old_pair(&self) -> Result<String> {
+        let cert = leaf_pem()?;
+        std::fs::write(self.path("cert.pem"), &cert)?;
+        std::fs::write(self.path("key.pem"), OLD_KEY)?;
+        Ok(cert)
+    }
+
     /// `run` with `cert.pem` and `key.pem` as outputs.
     async fn run(&self, extra: &[&str]) -> Result<()> {
         self.run_to(&self.path("cert.pem"), &self.path("key.pem"), extra)
@@ -278,3 +286,15 @@ async fn mock_serves_same_route_in_sequence() -> Result<()> {
     assert_eq!(flow.orders()?.len(), 2);
     Ok(())
 }
+
+// ── Renewal replaces the key ────────────────────────────────────────────────
+
+#[tokio::test]
+async fn renewal_overwrites_existing_key_without_force() -> Result<()> {
+    let flow = Flow::new().await?;
+    flow.write_old_pair()?;
+    flow.run(&["--days", "9999"]).await?;
+    assert_eq!(flow.read("cert.pem")?, flow.issued);
+    assert!(flow.read("key.pem")?.contains("PRIVATE KEY"));
+    Ok(())
+}
~~~~

```sh
bash .git/p0.sh apply T5-red
cargo test --locked flow_tests 2>&1 | tail -n 18
```

**Expected: it FAILS**, with this in the output:

```text
refusing to overwrite existing file
test result: FAILED. 4 passed; 1 failed
```


**Step 2: fix the code.**

<!-- patch: T5-green -->
~~~~diff
diff --git a/src/handlers/run_flow/finalize.rs b/src/handlers/run_flow/finalize.rs
index 8cda505..7328bfc 100644
--- a/src/handlers/run_flow/finalize.rs
+++ b/src/handlers/run_flow/finalize.rs
@@ -209,17 +209,13 @@ async fn persist_private_key(
         .context("ensure_secret_perms task panicked")?
         .with_context(|| format!("failed to re-assert 0600 on {key_display}"))?;
     } else {
-        let force = ctx.force;
+        let overwrite = if ctx.force || ctx.replacing_existing {
+            crate::fs_secure::Overwrite::Allow
+        } else {
+            crate::fs_secure::Overwrite::Forbid
+        };
         tokio::task::spawn_blocking(move || {
-            crate::fs_secure::write_secret_file(
-                &key_output_owned,
-                &key_bytes,
-                if force {
-                    crate::fs_secure::Overwrite::Allow
-                } else {
-                    crate::fs_secure::Overwrite::Forbid
-                },
-            )
+            crate::fs_secure::write_secret_file(&key_output_owned, &key_bytes, overwrite)
         })
         .await
         .context("write_secret_file task panicked")?
diff --git a/src/handlers/run_flow/mod.rs b/src/handlers/run_flow/mod.rs
index e45ac47..1f615cb 100644
--- a/src/handlers/run_flow/mod.rs
+++ b/src/handlers/run_flow/mod.rs
@@ -62,6 +62,9 @@ pub(super) struct RunContext<'a> {
     pub cert_key_alg: CertKeyAlgorithm,
     pub profile: Option<&'a str>,
     pub force: bool,
+    /// `cert_output` existed when the run started, so this run replaces that
+    /// certificate and may overwrite its key. Set in `cmd_run`.
+    pub replacing_existing: bool,
     pub contact: Option<&'a str>,
     pub cleanup_registry: &'a crate::cleanup::CleanupRegistry,
 
@@ -125,6 +128,7 @@ impl<'a> RunContext<'a> {
             cert_key_alg: args.cert_key_algorithm,
             profile: args.profile.as_deref(),
             force: args.force,
+            replacing_existing: false,
             contact: args.contact.as_deref(),
             cleanup_registry,
             domains,
@@ -201,6 +205,7 @@ pub(crate) async fn cmd_run(
     preflight::run(cli, args).await?;
 
     let mut ctx = RunContext::build(cli, args, challenge_type, cleanup_registry)?;
+    ctx.replacing_existing = crate::fs_secure::path_exists(ctx.cert_output).await;
 
     match renewal::check(&mut ctx).await? {
         renewal::RenewalDecision::Skip => return Ok(()),
diff --git a/src/handlers/run_flow/preflight.rs b/src/handlers/run_flow/preflight.rs
index 810d8ba..d82f1b3 100644
--- a/src/handlers/run_flow/preflight.rs
+++ b/src/handlers/run_flow/preflight.rs
@@ -51,8 +51,8 @@ pub(super) async fn run(cli: &Cli, args: &RunArgs) -> Result<()> {
     // nor --force is set. Catches the footgun where the CA issues a cert
     // and then fs_secure rejects the key write, orphaning the cert.
     // Renewal paths (cert_output exists) bypass this: renewal::check may
-    // decide Skip (no write), and Renew/Reissue inherently overwrite the
-    // existing keypair by user intent.
+    // decide Skip (no write), and Renew/Reissue replace the existing key
+    // without --force (`RunContext::replacing_existing`).
     if !args.force
         && args.reuse_key.is_none()
         && !crate::fs_secure::path_exists(&args.cert_output).await
~~~~

```sh
bash .git/p0.sh apply T5-green
cargo test --locked flow_tests 2>&1 | tail -n 5
```

**Expected: it PASSES**, `5 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `258 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: let a renewal replace the private key without --force' && git log --oneline -1
```

---

## Task 6: Check both output paths before ordering

Plan: 0b. Files: `src/fs_secure.rs`, `src/handlers/run_flow/{mod,finalize,flow_tests}.rs`.

An unusable path was only noticed after the CA had issued the certificate.

**Step 1: add the tests.**

<!-- patch: T6-red -->
~~~~diff
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
index 35b5b19..c1acc9f 100644
--- a/src/handlers/run_flow/flow_tests.rs
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -298,3 +298,72 @@ async fn renewal_overwrites_existing_key_without_force() -> Result<()> {
     assert!(flow.read("key.pem")?.contains("PRIVATE KEY"));
     Ok(())
 }
+
+// ── Unusable output paths are found before anything is ordered ──────────────
+
+#[tokio::test]
+async fn unwritable_cert_output_refused_before_order() -> Result<()> {
+    let flow = Flow::new().await?;
+    let dir = flow.path("cert-dir");
+    std::fs::create_dir(&dir)?;
+    let err = error_of(flow.run_to(&dir, &flow.path("key.pem"), &[]).await);
+    assert!(err.contains("--cert-output"), "{err}");
+    assert!(flow.orders()?.is_empty(), "no order may be placed");
+    Ok(())
+}
+
+#[tokio::test]
+async fn unwritable_key_dir_refused_before_order() -> Result<()> {
+    let flow = Flow::new().await?;
+    std::fs::write(flow.path("file"), "not a directory")?;
+    let key = flow.path("file").join("key.pem");
+    let err = error_of(flow.run_to(&flow.path("cert.pem"), &key, &[]).await);
+    assert!(err.contains("--key-output"), "{err}");
+    assert!(flow.orders()?.is_empty(), "no order may be placed");
+    Ok(())
+}
+
+#[cfg(unix)]
+#[tokio::test]
+async fn symlinked_key_refused_before_order() -> Result<()> {
+    let flow = Flow::new().await?;
+    flow.write_old_pair()?;
+    std::fs::rename(flow.path("key.pem"), flow.path("real.pem"))?;
+    std::os::unix::fs::symlink(flow.path("real.pem"), flow.path("key.pem"))?;
+    let err = error_of(flow.run(&["--days", "9999"]).await);
+    assert!(err.contains("symlink"), "{err}");
+    assert_eq!(flow.read("real.pem")?, OLD_KEY);
+    assert!(flow.orders()?.is_empty(), "no order may be placed");
+    Ok(())
+}
+
+#[tokio::test]
+async fn account_key_as_key_output_refused() -> Result<()> {
+    let flow = Flow::new().await?;
+    flow.write_old_pair()?;
+    let account_key = flow.read("account.key")?;
+    let err = error_of(
+        flow.run_to(
+            &flow.path("cert.pem"),
+            &flow.path("account.key"),
+            &["--days", "9999"],
+        )
+        .await,
+    );
+    assert!(err.contains("is the account key"), "{err}");
+    assert_eq!(flow.read("account.key")?, account_key);
+    assert!(flow.orders()?.is_empty(), "no order may be placed");
+    Ok(())
+}
+
+#[tokio::test]
+async fn output_checks_leave_no_files_behind() -> Result<()> {
+    let flow = Flow::new().await?;
+    flow.run(&[]).await?;
+    let mut names: Vec<String> = std::fs::read_dir(flow.tmp.path())?
+        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
+        .collect::<Result<_>>()?;
+    names.sort();
+    assert_eq!(names, ["account.key", "cert.pem", "key.pem"]);
+    Ok(())
+}
~~~~

```sh
bash .git/p0.sh apply T6-red
cargo test --locked flow_tests 2>&1 | tail -n 36
```

**Expected: it FAILS**, with this in the output:

```text
no order may be placed
the run must fail: ()
test result: FAILED. 6 passed; 4 failed
```


**Step 2: fix the code.**

<!-- patch: T6-green -->
~~~~diff
diff --git a/src/fs_secure.rs b/src/fs_secure.rs
index 32326a9..6f085dd 100644
--- a/src/fs_secure.rs
+++ b/src/fs_secure.rs
@@ -42,19 +42,7 @@ pub(crate) fn write_secret_file(path: &Path, contents: &[u8], overwrite: Overwri
         );
     }
 
-    let parent = path
-        .parent()
-        .filter(|p| !p.as_os_str().is_empty())
-        .unwrap_or_else(|| Path::new("."));
-    if !parent.exists() {
-        std::fs::create_dir_all(parent)
-            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
-    }
-
-    let file_name = path
-        .file_name()
-        .with_context(|| format!("invalid output path {}", path.display()))?
-        .to_string_lossy();
+    let (parent, file_name) = ensure_parent_dir(path)?;
 
     // Create the temp file under an unpredictable, randomly-suffixed name with
     // `O_EXCL` (`create_new`) and never `remove_file` an existing temp first:
@@ -80,6 +68,65 @@ pub(crate) fn write_secret_file(path: &Path, contents: &[u8], overwrite: Overwri
     Ok(())
 }
 
+/// Create the parent directory of `path` if it is missing, and return it with
+/// the file name.
+fn ensure_parent_dir(path: &Path) -> Result<(&Path, std::borrow::Cow<'_, str>)> {
+    let parent = path
+        .parent()
+        .filter(|p| !p.as_os_str().is_empty())
+        .unwrap_or_else(|| Path::new("."));
+    if !parent.exists() {
+        std::fs::create_dir_all(parent)
+            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
+    }
+    let file_name = path
+        .file_name()
+        .with_context(|| format!("invalid output path {}", path.display()))?
+        .to_string_lossy();
+    Ok((parent, file_name))
+}
+
+/// Check that a file can be created next to `path`, by creating and removing
+/// an empty temporary one. Creates a missing parent directory.
+fn check_can_create(path: &Path) -> Result<()> {
+    let (parent, file_name) = ensure_parent_dir(path)?;
+    let tmp_path = write_unique_temp_file(parent, &file_name, b"")?;
+    std::fs::remove_file(&tmp_path)
+        .with_context(|| format!("failed to remove temp file {}", tmp_path.display()))
+}
+
+/// Check that [`write_secret_file`] with [`Overwrite::Allow`] could write
+/// `path`, without changing it.
+pub(crate) fn check_secret_target(path: &Path) -> Result<()> {
+    if let Ok(meta) = std::fs::symlink_metadata(path) {
+        if meta.file_type().is_symlink() {
+            bail!(
+                "refusing to overwrite symlink {} (remove it manually)",
+                path.display()
+            );
+        }
+        if meta.is_dir() {
+            bail!("{} is a directory", path.display());
+        }
+    }
+    check_can_create(path)
+}
+
+/// Check that `std::fs::write` could write `path`, without changing it.
+pub(crate) fn check_plain_target(path: &Path) -> Result<()> {
+    match std::fs::metadata(path) {
+        Ok(meta) if meta.is_dir() => bail!("{} is a directory", path.display()),
+        Ok(meta) if meta.is_file() => std::fs::OpenOptions::new()
+            .write(true)
+            .open(path)
+            .map(drop)
+            .with_context(|| format!("{} is not writable", path.display())),
+        // A device or a pipe: opening it could block or have side effects.
+        Ok(_) => Ok(()),
+        Err(_) => check_can_create(path),
+    }
+}
+
 const TEMP_NAME_RETRIES: u32 = 8;
 
 /// Write `contents` to a freshly created, randomly named temp file in `parent`
diff --git a/src/handlers/run_flow/finalize.rs b/src/handlers/run_flow/finalize.rs
index 7328bfc..6f62c84 100644
--- a/src/handlers/run_flow/finalize.rs
+++ b/src/handlers/run_flow/finalize.rs
@@ -302,6 +302,32 @@ async fn run_cert_issued_hook(ctx: &RunContext<'_>, key_encrypted: bool) -> Resu
     Ok(())
 }
 
+/// Check both output paths before anything is ordered. A certificate that
+/// cannot be saved is wasted and still counts against the CA's rate limits.
+// cancel-safe: at worst leaves an empty temporary file or a new directory.
+pub(super) async fn check_outputs(ctx: &RunContext<'_>) -> Result<()> {
+    let keeps_key_file = match ctx.reuse_key {
+        Some(src) => paths_resolve_same(src, ctx.key_output).await,
+        None => false,
+    };
+    if !keeps_key_file && paths_resolve_same(&ctx.cli.account_key, ctx.key_output).await {
+        anyhow::bail!(
+            "--key-output {} is the account key; choose another path",
+            ctx.key_output.display()
+        );
+    }
+    let key = (!keeps_key_file).then(|| ctx.key_output.to_path_buf());
+    let cert = ctx.cert_output.to_path_buf();
+    tokio::task::spawn_blocking(move || {
+        if let Some(key) = key {
+            crate::fs_secure::check_secret_target(&key).context("cannot write --key-output")?;
+        }
+        crate::fs_secure::check_plain_target(&cert).context("cannot write --cert-output")
+    })
+    .await
+    .context("output check task panicked")?
+}
+
 // cancel-safe: read-only canonicalize lookups, no side effects.
 async fn paths_resolve_same(a: &std::path::Path, b: &std::path::Path) -> bool {
     match (
diff --git a/src/handlers/run_flow/mod.rs b/src/handlers/run_flow/mod.rs
index 1f615cb..2724f68 100644
--- a/src/handlers/run_flow/mod.rs
+++ b/src/handlers/run_flow/mod.rs
@@ -212,6 +212,8 @@ pub(crate) async fn cmd_run(
         renewal::RenewalDecision::Reissue | renewal::RenewalDecision::Renew => {}
     }
 
+    finalize::check_outputs(&ctx).await?;
+
     let mut client = account_step::create_or_lookup(&mut ctx).await?;
 
     if ctx.pre_authorize {
~~~~

```sh
bash .git/p0.sh apply T6-green
cargo test --locked flow_tests 2>&1 | tail -n 5
```

**Expected: it PASSES**, `10 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `263 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: check the output paths before ordering a certificate' && git log --oneline -1
```

`output_checks_leave_no_files_behind` passes from the start: it guards the new check itself.

---

## Task 7: Undo a certificate write that failed

Plan: 0b. Files: `src/handlers/run_flow/{finalize,flow_tests}.rs`.

The key is written first, then the certificate. If the certificate write fails, for example on a full disk, the old pair must come back. On first issuance there is no old pair: the new key must stay, and the error must show how to download the certificate.

The old certificate is restored before the old key. If even that fails, the new key stays, because it is the only one that fits the issued certificate. This is slightly safer than the plan's "write both back".

**Step 1: prepare the code.** No behaviour changes yet; this only makes the write replaceable in tests. The warning "field `recovery` is never read" is expected until Step 3.

<!-- patch: T7-seam -->
~~~~diff
diff --git a/src/handlers/run_flow/finalize.rs b/src/handlers/run_flow/finalize.rs
index 6f62c84..035e872 100644
--- a/src/handlers/run_flow/finalize.rs
+++ b/src/handlers/run_flow/finalize.rs
@@ -36,10 +36,10 @@ pub(super) async fn finalize(
     let cert = download_certificate(ctx, client, order).await?;
     let password = resolve_key_password(ctx).await?;
     let (key_bytes, key_encrypted) = encode_key_bytes(key_pem, password).await?;
-    let skip_key_write = persist_private_key(ctx, key_bytes).await?;
+    let skip_key_write =
+        persist_pair(ctx, key_bytes, &cert, |path, pem| std::fs::write(path, pem)).await?;
     report_key_saved(ctx, skip_key_write, key_encrypted);
-    persist_certificate(ctx, &cert).await?;
-    report_certificate(ctx, &cert, key_encrypted);
+    report_certificate(ctx, &cert.pem, key_encrypted);
     run_cert_issued_hook(ctx, key_encrypted).await?;
 
     Ok(())
@@ -123,13 +123,46 @@ async fn poll_until_issued(
     Ok(order)
 }
 
+/// The issued certificate, and the command that downloads it again.
+pub(super) struct Issued {
+    pub(super) pem: String,
+    pub(super) recovery: String,
+}
+
+/// Quote `value` for a POSIX shell. The certificate URL comes from the server.
+fn shell_quote(value: &str) -> String {
+    format!("'{}'", value.replace('\'', r"'\''"))
+}
+
+/// The `download-cert` command for a certificate that could not be saved.
+pub(super) fn recovery_command(
+    ctx: &RunContext<'_>,
+    account_url: Option<&str>,
+    cert_url: &str,
+) -> String {
+    let mut command = format!(
+        "acme-client-rs --directory {} --account-key {}",
+        shell_quote(&ctx.cli.directory),
+        shell_quote(&ctx.cli.account_key.display().to_string()),
+    );
+    if let Some(url) = account_url {
+        command.push_str(" --account-url ");
+        command.push_str(&shell_quote(url));
+    }
+    command.push_str(" download-cert --output ");
+    command.push_str(&shell_quote(&ctx.cert_output.display().to_string()));
+    command.push(' ');
+    command.push_str(&shell_quote(cert_url));
+    command
+}
+
 // NOT cancel-safe: runs after finalize POST; dropping before disk persistence
 // can lose the issued certificate for this run.
 async fn download_certificate(
     ctx: &RunContext<'_>,
     client: &mut AcmeClient,
     order: Order,
-) -> Result<String> {
+) -> Result<Issued> {
     info!(
         "Step {}: Downloading certificate",
         if ctx.pre_authorize { 7 } else { 6 }
@@ -137,7 +170,10 @@ async fn download_certificate(
     let cert_url = order
         .certificate
         .context("order is valid but has no certificate URL")?;
-    client.download_certificate(&cert_url).await
+    Ok(Issued {
+        pem: client.download_certificate(&cert_url).await?,
+        recovery: recovery_command(ctx, client.account_url(), cert_url.as_str()),
+    })
 }
 
 // cancel-safe: only consumes an in-memory CLI password synchronously or reads
@@ -242,13 +278,38 @@ fn report_key_saved(ctx: &RunContext<'_>, skip_key_write: bool, key_encrypted: b
     }
 }
 
+/// How the certificate file is written. Tests pass one that fails.
+type CertWriter = fn(&std::path::Path, &[u8]) -> std::io::Result<()>;
+
+/// Write the key, then the certificate. Returns whether the key file was kept
+/// as it is (`--reuse-key`).
+///
+/// The order matters: after a crash between the two, the old certificate is
+/// still due and the next run repairs the pair. The other way round, a fresh
+/// certificate without its key would make later runs skip.
+// NOT cancel-safe: dropping between the two writes leaves a mismatched pair.
+pub(super) async fn persist_pair(
+    ctx: &RunContext<'_>,
+    key_bytes: zeroize::Zeroizing<Vec<u8>>,
+    cert: &Issued,
+    write_cert: CertWriter,
+) -> Result<bool> {
+    let skip_key_write = persist_private_key(ctx, key_bytes).await?;
+    persist_certificate(ctx, &cert.pem, write_cert).await?;
+    Ok(skip_key_write)
+}
+
 // NOT cancel-safe: writes the issued certificate to disk; dropping may leave
 // certificate persistence incomplete after successful issuance.
-async fn persist_certificate(ctx: &RunContext<'_>, cert: &str) -> Result<()> {
+async fn persist_certificate(
+    ctx: &RunContext<'_>,
+    cert: &str,
+    write_cert: CertWriter,
+) -> Result<()> {
     let cert_output_owned = ctx.cert_output.to_path_buf();
     let cert_bytes = cert.as_bytes().to_vec();
     let cert_display = ctx.cert_output.display().to_string();
-    tokio::task::spawn_blocking(move || std::fs::write(&cert_output_owned, &cert_bytes))
+    tokio::task::spawn_blocking(move || write_cert(&cert_output_owned, &cert_bytes))
         .await
         .context("certificate write task panicked")?
         .with_context(|| format!("failed to write certificate to {cert_display}"))?;
~~~~

```sh
bash .git/p0.sh apply T7-seam
cargo test --locked flow_tests 2>&1 | tail -n 3
```

**Expected: it PASSES**, `10 passed; 0 failed`.

**Step 2: add the tests.**

<!-- patch: T7-red -->
~~~~diff
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
index c1acc9f..4f3a89f 100644
--- a/src/handlers/run_flow/flow_tests.rs
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -13,7 +13,8 @@ use anyhow::{Context, Result};
 use base64::Engine;
 use base64::engine::general_purpose::URL_SAFE_NO_PAD;
 
-use super::cmd_run;
+use super::finalize::{Issued, persist_pair, recovery_command};
+use super::{RunContext, cmd_run};
 use crate::cli::{Cli, Commands};
 use crate::test_support::{CapturedRequest, Route, collect_captured, spawn_mock};
 
@@ -367,3 +368,95 @@ async fn output_checks_leave_no_files_behind() -> Result<()> {
     assert_eq!(names, ["account.key", "cert.pem", "key.pem"]);
     Ok(())
 }
+
+// ── A certificate that cannot be saved ──────────────────────────────────────
+
+const NEW_KEY: &str = "new key, not a real one\n";
+
+/// Fails like a full disk: the old content is gone, the new is incomplete.
+fn torn_write(path: &Path, _pem: &[u8]) -> std::io::Result<()> {
+    std::fs::write(path, "torn")?;
+    Err(std::io::Error::other("disk full"))
+}
+
+impl Flow {
+    /// Save a new pair with [`torn_write`] and return the error text.
+    async fn save_with_torn_write(&self) -> Result<String> {
+        let cli = <Cli as clap::Parser>::try_parse_from([
+            "acme-client-rs",
+            "run",
+            "--cert-output",
+            &self.path("cert.pem").display().to_string(),
+            "--key-output",
+            &self.path("key.pem").display().to_string(),
+            "example.com",
+        ])?;
+        let Commands::Run(args) = &cli.command else {
+            anyhow::bail!("not a `run` command");
+        };
+        let registry = crate::cleanup::CleanupRegistry::new();
+        let challenge = crate::types::ChallengeType::parse_strict(&args.challenge_type)?;
+        let mut ctx = RunContext::build(&cli, args, challenge, &registry)?;
+        ctx.replacing_existing = self.path("cert.pem").exists();
+        let issued = Issued {
+            pem: self.issued.clone(),
+            recovery: "RECOVERY COMMAND".to_owned(),
+        };
+        let key = zeroize::Zeroizing::new(NEW_KEY.as_bytes().to_vec());
+        Ok(error_of(
+            persist_pair(&ctx, key, &issued, torn_write).await.map(drop),
+        ))
+    }
+}
+
+#[tokio::test]
+async fn failed_cert_write_restores_old_pair() -> Result<()> {
+    let flow = Flow::new().await?;
+    let old_cert = flow.write_old_pair()?;
+    let err = flow.save_with_torn_write().await?;
+    assert_eq!(flow.read("cert.pem")?, old_cert);
+    assert_eq!(flow.read("key.pem")?, OLD_KEY);
+    assert!(err.contains("disk full"), "{err}");
+    assert!(err.contains("were restored"), "{err}");
+    Ok(())
+}
+
+#[tokio::test]
+async fn fresh_issue_failed_cert_write_keeps_key() -> Result<()> {
+    let flow = Flow::new().await?;
+    let err = flow.save_with_torn_write().await?;
+    assert_eq!(flow.read("key.pem")?, NEW_KEY);
+    assert!(err.contains("disk full"), "{err}");
+    assert!(err.contains("RECOVERY COMMAND"), "{err}");
+    Ok(())
+}
+
+#[test]
+fn recovery_command_is_complete_and_quoted() -> Result<()> {
+    let cli = <Cli as clap::Parser>::try_parse_from([
+        "acme-client-rs",
+        "--directory",
+        "https://ca.example/dir",
+        "--account-key",
+        "/etc/acme/it's.key",
+        "run",
+        "--cert-output",
+        "/etc/ssl/cert.pem",
+        "example.com",
+    ])?;
+    let Commands::Run(args) = &cli.command else {
+        anyhow::bail!("not a `run` command");
+    };
+    let registry = crate::cleanup::CleanupRegistry::new();
+    let challenge = crate::types::ChallengeType::parse_strict(&args.challenge_type)?;
+    let ctx = RunContext::build(&cli, args, challenge, &registry)?;
+    assert_eq!(
+        recovery_command(
+            &ctx,
+            Some("https://ca.example/acct/1"),
+            "https://ca.example/cert/1;$(id)"
+        ),
+        r"acme-client-rs --directory 'https://ca.example/dir' --account-key '/etc/acme/it'\''s.key' --account-url 'https://ca.example/acct/1' download-cert --output '/etc/ssl/cert.pem' 'https://ca.example/cert/1;$(id)'"
+    );
+    Ok(())
+}
~~~~

```sh
bash .git/p0.sh apply T7-red
cargo test --locked flow_tests 2>&1 | tail -n 24
```

**Expected: it FAILS**, with this in the output:

```text
disk full
  left: "torn"
test result: FAILED. 11 passed; 2 failed
```


**Step 3: fix the code.**

<!-- patch: T7-green -->
~~~~diff
diff --git a/src/handlers/run_flow/finalize.rs b/src/handlers/run_flow/finalize.rs
index 035e872..4566a5d 100644
--- a/src/handlers/run_flow/finalize.rs
+++ b/src/handlers/run_flow/finalize.rs
@@ -294,9 +294,73 @@ pub(super) async fn persist_pair(
     cert: &Issued,
     write_cert: CertWriter,
 ) -> Result<bool> {
+    let old_pair = read_old_pair(ctx).await?;
     let skip_key_write = persist_private_key(ctx, key_bytes).await?;
-    persist_certificate(ctx, &cert.pem, write_cert).await?;
-    Ok(skip_key_write)
+    let Err(err) = persist_certificate(ctx, &cert.pem, write_cert).await else {
+        return Ok(skip_key_write);
+    };
+    if let Some(old_pair) = old_pair {
+        match restore_old_pair(ctx, old_pair, skip_key_write).await {
+            Ok(()) => return Err(err.context("the old certificate and key were restored")),
+            Err(e) => tracing::warn!("Could not restore the old certificate and key: {e:#}"),
+        }
+    }
+    Err(err.context(format!(
+        "the certificate was issued but could not be saved. Its private key is in {}. \
+         Fix the problem, then download the certificate with this command, adding any \
+         other global options you normally use:\n  {}\n",
+        ctx.key_output.display(),
+        cert.recovery
+    )))
+}
+
+struct OldPair {
+    cert: Vec<u8>,
+    key: zeroize::Zeroizing<Vec<u8>>,
+}
+
+/// The certificate and key on disk, or `None` unless both are regular files.
+// cancel-safe: only reads.
+async fn read_old_pair(ctx: &RunContext<'_>) -> Result<Option<OldPair>> {
+    let cert_path = ctx.cert_output.to_path_buf();
+    let key_path = ctx.key_output.to_path_buf();
+    tokio::task::spawn_blocking(move || {
+        if !cert_path.is_file() || !key_path.is_file() {
+            return None;
+        }
+        Some(OldPair {
+            cert: std::fs::read(&cert_path).ok()?,
+            key: zeroize::Zeroizing::new(std::fs::read(&key_path).ok()?),
+        })
+    })
+    .await
+    .context("old certificate read task panicked")
+}
+
+/// Put the old pair back. The certificate goes first: if even that fails, the
+/// new key must stay, because only it fits the certificate the CA issued.
+// NOT cancel-safe: dropping between the two writes leaves a mismatched pair.
+async fn restore_old_pair(
+    ctx: &RunContext<'_>,
+    old_pair: OldPair,
+    key_unchanged: bool,
+) -> Result<()> {
+    let cert_path = ctx.cert_output.to_path_buf();
+    let key_path = ctx.key_output.to_path_buf();
+    tokio::task::spawn_blocking(move || {
+        std::fs::write(&cert_path, &old_pair.cert)
+            .with_context(|| format!("failed to write {}", cert_path.display()))?;
+        if key_unchanged {
+            return Ok(());
+        }
+        crate::fs_secure::write_secret_file(
+            &key_path,
+            &old_pair.key,
+            crate::fs_secure::Overwrite::Allow,
+        )
+    })
+    .await
+    .context("restore task panicked")?
 }
 
 // NOT cancel-safe: writes the issued certificate to disk; dropping may leave
~~~~

```sh
bash .git/p0.sh apply T7-green
cargo test --locked flow_tests 2>&1 | tail -n 5
```

**Expected: it PASSES**, `13 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `266 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: restore the old certificate and key when saving fails' && git log --oneline -1
```

`recovery_command_is_complete_and_quoted` passes from the start: Step 1 added that function.

---

## Task 8: Recover from `alreadyReplaced`

Plan: 0b. Files: `src/types.rs`, `src/client/acme.rs`, `src/handlers/run_flow/{order_step,flow_tests}.rs`.

With `--ari`, the order names the old certificate in `replaces`. If an earlier run lost its new certificate, the CA answers every later order with HTTP 409 `alreadyReplaced` (RFC 9773 §5). Order **once** more without `replaces`.

**Step 1: add the tests.**

<!-- patch: T8-red -->
~~~~diff
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
index 4f3a89f..add039c 100644
--- a/src/handlers/run_flow/flow_tests.rs
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -460,3 +460,42 @@ fn recovery_command_is_complete_and_quoted() -> Result<()> {
     );
     Ok(())
 }
+
+// ── The CA already issued a replacement (RFC 9773 §5) ───────────────────────
+
+#[tokio::test]
+async fn already_replaced_retries_without_replaces() -> Result<()> {
+    let flow = Flow::with_order_errors(&["alreadyReplaced"]).await?;
+    flow.write_old_pair()?;
+    flow.run(&["--ari"]).await?;
+    let orders = flow.orders()?;
+    assert_eq!(orders.len(), 2);
+    let replaces: Vec<bool> = orders
+        .iter()
+        .map(|order| order.get("replaces").is_some())
+        .collect();
+    assert_eq!(replaces, [true, false]);
+    assert_eq!(flow.read("cert.pem")?, flow.issued);
+    Ok(())
+}
+
+#[tokio::test]
+async fn already_replaced_is_retried_only_once() -> Result<()> {
+    let flow = Flow::with_order_errors(&["alreadyReplaced", "alreadyReplaced"]).await?;
+    let old_cert = flow.write_old_pair()?;
+    let err = error_of(flow.run(&["--ari"]).await);
+    assert!(err.contains("alreadyReplaced"), "{err}");
+    assert_eq!(flow.orders()?.len(), 2);
+    assert_eq!(flow.read("cert.pem")?, old_cert);
+    Ok(())
+}
+
+#[tokio::test]
+async fn other_order_errors_are_not_retried() -> Result<()> {
+    let flow = Flow::with_order_errors(&["rateLimited"]).await?;
+    flow.write_old_pair()?;
+    let err = error_of(flow.run(&["--ari"]).await);
+    assert!(err.contains("rateLimited"), "{err}");
+    assert_eq!(flow.orders()?.len(), 1);
+    Ok(())
+}
~~~~

```sh
bash .git/p0.sh apply T8-red
cargo test --locked -- already_replaced other_order 2>&1 | tail -n 22
```

**Expected: it FAILS**, with this in the output:

```text
refused by the mock CA (urn:ietf:params:acme:error:alreadyReplaced)
test result: FAILED. 1 passed; 2 failed
```


**Step 2: fix the code.**

<!-- patch: T8-green -->
~~~~diff
diff --git a/src/client/acme.rs b/src/client/acme.rs
index db92fd9..56987fa 100644
--- a/src/client/acme.rs
+++ b/src/client/acme.rs
@@ -499,31 +499,46 @@ impl AcmeClient {
         identifiers: Vec<Identifier>,
         profile: Option<impl Into<String>>,
     ) -> Result<(Order, Url)> {
-        self.new_order_inner(identifiers, None, profile.map(Into::into))
-            .await
+        let resp = self
+            .post_new_order(identifiers, None, profile.map(Into::into))
+            .await?;
+        self.read_new_order(&resp)
     }
 
     /// Submit a replacement order (ARI, RFC 9773 §5).
     ///
-    /// `replaces` is the ARI certID of the certificate being replaced.
+    /// `replaces` is the ARI certID of the certificate being replaced. Returns
+    /// `None` if the CA answers `alreadyReplaced`: it has issued, or is
+    /// issuing, a replacement, so only an order without `replaces` can succeed.
     // NOT cancel-safe: creates a new (replaces) order on the CA per RFC 9773.
     pub(crate) async fn new_order_replacing(
         &mut self,
         identifiers: Vec<Identifier>,
         replaces: impl Into<String>,
         profile: Option<impl Into<String>>,
-    ) -> Result<(Order, Url)> {
-        self.new_order_inner(identifiers, Some(replaces.into()), profile.map(Into::into))
-            .await
+    ) -> Result<Option<(Order, Url)>> {
+        let resp = self
+            .post_new_order(identifiers, Some(replaces.into()), profile.map(Into::into))
+            .await?;
+        // Must run before `ensure_success`, which flattens the typed problem
+        // document into an opaque string and loses the variant we key on.
+        if resp.status.is_client_error()
+            && let Ok(err) = serde_json::from_slice::<AcmeError>(&resp.body)
+            && err.error_type == Some(AcmeErrorType::AlreadyReplaced)
+        {
+            warn!("The CA refused the replacement order: {err}");
+            return Ok(None);
+        }
+        self.read_new_order(&resp).map(Some)
     }
 
     // NOT cancel-safe: inner POST newOrder; same semantics as new_order.
-    async fn new_order_inner(
+    async fn post_new_order(
         &mut self,
         identifiers: Vec<Identifier>,
         replaces: Option<String>,
         profile: Option<String>,
-    ) -> Result<(Order, Url)> {
+    ) -> Result<AcmeResponse> {
         if replaces.is_some() {
             info!("Creating replacement order (ARI)");
         } else {
@@ -536,14 +551,16 @@ impl AcmeClient {
             replaces,
             profile,
         })?;
-        let resp = self
-            .transport
+        self.transport
             .signed_request(
                 &self.directory.new_order,
                 &self.directory.new_nonce,
                 &payload,
             )
-            .await?;
+            .await
+    }
+
+    fn read_new_order(&self, resp: &AcmeResponse) -> Result<(Order, Url)> {
         resp.ensure_success()?;
 
         let order_url = {
diff --git a/src/handlers/run_flow/order_step.rs b/src/handlers/run_flow/order_step.rs
index 36adb94..24e8f48 100644
--- a/src/handlers/run_flow/order_step.rs
+++ b/src/handlers/run_flow/order_step.rs
@@ -44,9 +44,20 @@ pub(super) async fn place(
 
     let (order, order_url) = if let Some(cert_id) = ctx.ari_cert_id.take() {
         info!("Using ARI replaces field (certID: {cert_id})");
-        client
-            .new_order_replacing(ids, cert_id, profile_owned)
-            .await?
+        let placed = client
+            .new_order_replacing(ids.clone(), cert_id, profile_owned.clone())
+            .await?;
+        if let Some(placed) = placed {
+            placed
+        } else {
+            // An earlier run got a replacement but could not save it. Without
+            // this, every --ari run fails until the old certificate expires.
+            tracing::warn!(
+                "Ordering again without the ARI replaces field; \
+                 the CA's ARI rate-limit exemption does not apply"
+            );
+            client.new_order(ids, profile_owned).await?
+        }
     } else {
         client.new_order(ids, profile_owned).await?
     };
diff --git a/src/types.rs b/src/types.rs
index 9098ef8..a788f7e 100644
--- a/src/types.rs
+++ b/src/types.rs
@@ -700,6 +700,9 @@ pub(crate) struct FinalizeRequest {
 #[serde(from = "String", into = "String")]
 pub enum AcmeErrorType {
     AccountDoesNotExist,
+    /// RFC 9773 §5: the certificate named in `replaces` already has a
+    /// replacement.
+    AlreadyReplaced,
     AlreadyRevoked,
     BadCsr,
     BadNonce,
@@ -746,6 +749,7 @@ impl AcmeErrorType {
     fn wire(&self) -> std::borrow::Cow<'_, str> {
         let kind = match self {
             Self::AccountDoesNotExist => "accountDoesNotExist",
+            Self::AlreadyReplaced => "alreadyReplaced",
             Self::AlreadyRevoked => "alreadyRevoked",
             Self::BadCsr => "badCSR",
             Self::BadNonce => "badNonce",
@@ -777,7 +781,7 @@ impl AcmeErrorType {
 
 impl std::fmt::Display for AcmeErrorType {
     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
-        // Identity on the 24 known URNs (all printable ASCII); scrubs `Unknown`.
+        // Identity on the known URNs (all printable ASCII); scrubs `Unknown`.
         f.write_str(&untrusted_inline(&self.wire()))
     }
 }
@@ -792,6 +796,7 @@ impl From<String> for AcmeErrorType {
     fn from(s: String) -> Self {
         match s.strip_prefix(ACME_ERROR_URN_PREFIX) {
             Some("accountDoesNotExist") => Self::AccountDoesNotExist,
+            Some("alreadyReplaced") => Self::AlreadyReplaced,
             Some("alreadyRevoked") => Self::AlreadyRevoked,
             Some("badCSR") => Self::BadCsr,
             Some("badNonce") => Self::BadNonce,
@@ -1463,10 +1468,11 @@ mod tests {
     }
 
     #[test]
-    fn acme_error_type_maps_every_rfc8555_urn_in_both_directions() {
+    fn acme_error_type_maps_every_known_urn_in_both_directions() {
         use AcmeErrorType as E;
         let table: &[(&str, E)] = &[
             ("accountDoesNotExist", E::AccountDoesNotExist),
+            ("alreadyReplaced", E::AlreadyReplaced),
             ("alreadyRevoked", E::AlreadyRevoked),
             ("badCSR", E::BadCsr),
             ("badNonce", E::BadNonce),
@@ -1491,7 +1497,7 @@ mod tests {
             ("unsupportedIdentifier", E::UnsupportedIdentifier),
             ("userActionRequired", E::UserActionRequired),
         ];
-        assert_eq!(table.len(), 24, "RFC 8555 §6.7 defines 24 error types");
+        assert_eq!(table.len(), 25, "24 from RFC 8555 §6.7, 1 from RFC 9773");
 
         for (kind, variant) in table {
             let urn = format!("{ACME_ERROR_URN_PREFIX}{kind}");
~~~~

```sh
bash .git/p0.sh apply T8-green
cargo test --locked -- already_replaced other_order acme_error 2>&1 | tail -n 5
```

**Expected: it PASSES**, `13 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `269 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: order again without replaces after alreadyReplaced' && git log --oneline -1
```

`other_order_errors_are_not_retried` passes from the start: it guards against retrying too much.

---

## Task 9: Make P-384 the default certificate key

Plan: 0f. Files: `src/defaults.rs`, `src/handlers/config.rs`, the three READMEs, `acme-client-rs.toml.example`.

A decision of the maintainer (D1). It must ship in the same release as Task 1: otherwise 2.5.4 users would go from P-384 to P-256 and back.

**Step 1: add the test.**

<!-- patch: T9-red -->
~~~~diff
diff --git a/src/handlers/config.rs b/src/handlers/config.rs
index a64a2d9..6645aa4 100644
--- a/src/handlers/config.rs
+++ b/src/handlers/config.rs
@@ -833,6 +833,38 @@ mod tests {
         assert!(!json_str.contains("PLAINTEXT-MUST-NOT-LEAK"));
     }
 
+    /// `run` and `show-config` must agree on the default certificate key.
+    #[test]
+    fn default_cert_key_is_p384() {
+        let (_, cli) = parse_cli(&["acme-client-rs", "run", "example.com"]);
+        let crate::cli::Commands::Run(args) = &cli.command else {
+            panic!("not a `run` command");
+        };
+        assert_eq!(args.cert_key_algorithm.to_string(), "ec-p384");
+
+        let cfg = Config {
+            global: GlobalConfig::default(),
+            run: RunConfig::default(),
+            account: AccountConfig::default(),
+        };
+        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config"]);
+        let ir = build_ir(&RenderContext {
+            cli: &cli,
+            loaded_config: Some(&cfg),
+            matches: &matches,
+            verbose: true,
+            show_secrets: false,
+            config_mode: true,
+            config_path: None,
+        });
+        let run = ir.run.expect("run section populated");
+        let entry = run
+            .iter()
+            .find(|e| e.key == "cert_key_algorithm")
+            .expect("cert_key_algorithm in run IR");
+        assert_eq!(entry.text_value, "ec-p384");
+    }
+
     #[test]
     fn show_config_text_renders_unset_optional_as_not_set() {
         // (b) An unset optional renders "(not set)" in text mode.
~~~~

```sh
bash .git/p0.sh apply T9-red
cargo test --locked default_cert_key 2>&1 | tail -n 14
```

**Expected: it FAILS**, with this in the output:

```text
left: "ec-p256"
 right: "ec-p384"
test result: FAILED. 0 passed; 1 failed
```


**Step 2: fix the code.**

<!-- patch: T9-green -->
~~~~diff
diff --git a/README-IMAGE.md b/README-IMAGE.md
index c64fb98..c2e1aad 100644
--- a/README-IMAGE.md
+++ b/README-IMAGE.md
@@ -260,7 +260,7 @@ docker run --rm -v ./acme-data:/data andrico21/acme-client-rs \
 
 ### Certificate Key Algorithm
 
-The certificate private key (used in the CSR) is separate from the account key. By default ECDSA P-256 is used; change it with `--cert-key-algorithm`:
+The certificate private key (used in the CSR) is separate from the account key. By default ECDSA P-384 is used; some old devices support only P-256. Change it with `--cert-key-algorithm`:
 
 ```sh
 docker run --rm -p 80:80 -v ./acme-data:/data andrico21/acme-client-rs \
@@ -270,7 +270,7 @@ docker run --rm -p 80:80 -v ./acme-data:/data andrico21/acme-client-rs \
     --contact admin@example.com example.com
 ```
 
-Supported values: `ec-p256` (P-256/SHA-256, default), `ec-p384` (P-384/SHA-384), `ed25519`.
+Supported values: `ec-p256` (P-256/SHA-256), `ec-p384` (P-384/SHA-384, default), `ed25519`.
 
 ## Challenge Types
 
@@ -1096,7 +1096,7 @@ Global options can be placed before or after the subcommand.
 | `--pre-authorize` | `false` | Pre-authorize identifiers via newAuthz before creating the order (RFC 8555 §7.4.1) |
 | `--persist-policy <POLICY>` | - | Policy for dns-persist-01 records (e.g., `wildcard`) |
 | `--persist-until <TIMESTAMP>` | - | Unix timestamp for dns-persist-01 `persistUntil` |
-| `--cert-key-algorithm <ALG>` | `ec-p256` | Certificate key algorithm: `ec-p256`, `ec-p384`, or `ed25519` |
+| `--cert-key-algorithm <ALG>` | `ec-p384` | Certificate key algorithm: `ec-p256`, `ec-p384`, or `ed25519` |
 | `--ari` | `false` | **ARI renewal mode (RFC 9773):** query the server's suggested window; include `replaces` on renewal. Falls back to `--days`. |
 | `--reissue-on-mismatch` | `false` | Allow reissuance when requested domains differ from the existing cert's SANs |
 | `--print-cert` | `false` | Print the issued certificate PEM to stdout after saving |
diff --git a/README.RUS.md b/README.RUS.md
index 28989ad..970b5dc 100644
--- a/README.RUS.md
+++ b/README.RUS.md
@@ -91,20 +91,20 @@ acme-client-rs generate-key --algorithm ed25519
 
 ### Алгоритм ключа сертификата
 
-Закрытый ключ сертификата (используемый в CSR) отделён от ключа аккаунта. По умолчанию используется ECDSA P-256. Изменить можно с помощью `--cert-key-algorithm`:
+Закрытый ключ сертификата (используемый в CSR) отделён от ключа аккаунта. По умолчанию используется ECDSA P-384. Некоторые старые устройства поддерживают только P-256; для них используйте `ec-p256`. Изменить можно с помощью `--cert-key-algorithm`:
 
 ```sh
-# По умолчанию: ECDSA P-256
-acme-client-rs run --cert-key-algorithm ec-p256 ...
-
-# ECDSA P-384
+# По умолчанию: ECDSA P-384
 acme-client-rs run --cert-key-algorithm ec-p384 ...
 
+# ECDSA P-256
+acme-client-rs run --cert-key-algorithm ec-p256 ...
+
 # Ed25519
 acme-client-rs run --cert-key-algorithm ed25519 ...
 ```
 
-Поддерживаемые значения: `ec-p256` (P-256/SHA-256, по умолчанию), `ec-p384` (P-384/SHA-384), `ed25519`.
+Поддерживаемые значения: `ec-p256` (P-256/SHA-256), `ec-p384` (P-384/SHA-384, по умолчанию), `ed25519`.
 
 ### Вызов DNS-01
 
@@ -1346,7 +1346,7 @@ PEBBLE_VA_ALWAYS_VALID=1 pebble -config ./test/config/pebble-config.json
 | `--pre-authorize` | `false` | Предварительная авторизация идентификаторов через newAuthz перед созданием заказа (RFC 8555 Section 7.4.1) |
 | `--persist-policy <POLICY>` | - | Политика для записей dns-persist-01 (например, `wildcard` для области wildcard + поддомены) |
 | `--persist-until <TIMESTAMP>` | - | Unix-метка времени для параметра `persistUntil` в dns-persist-01 |
-| `--cert-key-algorithm <ALG>` | `ec-p256` | Алгоритм ключа сертификата для CSR: `ec-p256`, `ec-p384` или `ed25519` |
+| `--cert-key-algorithm <ALG>` | `ec-p384` | Алгоритм ключа сертификата для CSR: `ec-p256`, `ec-p384` или `ed25519` |
 | `--ari` | `false` | **Режим продления ARI (RFC 9773):** запрос рекомендуемого окна продления от сервера и пропуск выпуска, если окно ещё не открылось. При продлении поле `replaces` включается в заказ для связывания нового сертификата со старым. Переход на `--days`, если ARI недоступна. |
 | `--reissue-on-mismatch` | `false` | Разрешить перевыпуск при несовпадении запрошенных доменов с SAN существующего сертификата (по умолчанию: пропуск с предупреждением) |
 | `--print-cert` | `false` | Вывести PEM выпущенного сертификата в stdout после сохранения в файл |
diff --git a/README.md b/README.md
index b077e45..542adb3 100644
--- a/README.md
+++ b/README.md
@@ -91,20 +91,20 @@ acme-client-rs generate-key --algorithm ed25519
 
 ### Certificate Key Algorithm
 
-The certificate private key (used in the CSR) is separate from the account key. By default, ECDSA P-256 is used. You can change it with `--cert-key-algorithm`:
+The certificate private key (used in the CSR) is separate from the account key. By default, ECDSA P-384 is used. Some old devices support only P-256; use `ec-p256` for them. You can change it with `--cert-key-algorithm`:
 
 ```sh
-# Default: ECDSA P-256
-acme-client-rs run --cert-key-algorithm ec-p256 ...
-
-# ECDSA P-384
+# Default: ECDSA P-384
 acme-client-rs run --cert-key-algorithm ec-p384 ...
 
+# ECDSA P-256
+acme-client-rs run --cert-key-algorithm ec-p256 ...
+
 # Ed25519
 acme-client-rs run --cert-key-algorithm ed25519 ...
 ```
 
-Supported values: `ec-p256` (P-256/SHA-256, default), `ec-p384` (P-384/SHA-384), `ed25519`.
+Supported values: `ec-p256` (P-256/SHA-256), `ec-p384` (P-384/SHA-384, default), `ed25519`.
 
 ### DNS-01 Challenge
 
@@ -1375,7 +1375,7 @@ Global options can be placed before or after the subcommand.
 | `--pre-authorize` | `false` | Pre-authorize identifiers via newAuthz before creating the order (RFC 8555 Section 7.4.1) |
 | `--persist-policy <POLICY>` | - | Policy for dns-persist-01 records (e.g., `wildcard` for wildcard + subdomain scope) |
 | `--persist-until <TIMESTAMP>` | - | Unix timestamp for dns-persist-01 `persistUntil` parameter |
-| `--cert-key-algorithm <ALG>` | `ec-p256` | Certificate key algorithm for CSR: `ec-p256`, `ec-p384`, or `ed25519` |
+| `--cert-key-algorithm <ALG>` | `ec-p384` | Certificate key algorithm for CSR: `ec-p256`, `ec-p384`, or `ed25519` |
 | `--ari` | `false` | **ARI renewal mode (RFC 9773):** query the server's suggested renewal window and skip issuance if the window has not opened. When renewing, the `replaces` field is included in the order to link the new cert to the old one. Falls back to `--days` if ARI is unavailable. |
 | `--reissue-on-mismatch` | `false` | Allow reissuance when requested domains differ from the existing certificate's SANs (default: skip with warning) |
 | `--print-cert` | `false` | Print the issued certificate PEM to stdout after saving to file |
diff --git a/acme-client-rs.toml.example b/acme-client-rs.toml.example
index 94f33fd..9a9e8f5 100644
--- a/acme-client-rs.toml.example
+++ b/acme-client-rs.toml.example
@@ -230,8 +230,8 @@
 # Certificate key algorithm for CSR generation.
 # Supported values: "ec-p256" (ECDSA P-256), "ec-p384" (ECDSA P-384), "ed25519".
 # CLI: --cert-key-algorithm
-# Default: "ec-p256"
-# cert_key_algorithm = "ec-p256"
+# Default: "ec-p384"
+# cert_key_algorithm = "ec-p384"
 
 # Reissue the certificate if the requested domains differ from the existing
 # certificate's SANs. Without this, `run` skips reissuance when the cert is
diff --git a/src/defaults.rs b/src/defaults.rs
index 829b746..0e4d626 100644
--- a/src/defaults.rs
+++ b/src/defaults.rs
@@ -38,7 +38,7 @@ pub(crate) mod run {
 
     pub(crate) const KEY_OUTPUT_FILE: &str = "private.key";
 
-    pub(crate) const CERT_KEY_ALGORITHM: &str = "ec-p256";
+    pub(crate) const CERT_KEY_ALGORITHM: &str = "ec-p384";
 }
 
 /// Internal polling intervals. NOT user-configurable — these tune how often
~~~~

```sh
bash .git/p0.sh apply T9-green
cargo test --locked -- default_cert_key clap_defaults cert_key_curve 2>&1 | tail -n 5
```

**Expected: it PASSES**, `3 passed; 0 failed`.


Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `270 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'feat!: make ECDSA P-384 the default certificate key' && git log --oneline -1
```

`cert_key_curve_matches_option` from Task 1 is the plan's `explicit_p256_still_works`.

---

## Task 10: install a TLS provider

Plan: 0a. Files: `Cargo.toml`, `Cargo.lock`, `src/client/http_transport.rs`.

The MIPS releases use `ring` instead of `aws-lc`, and nothing told rustls to use it, so they crash on first network use. The existing tests show it once they can be built that way.

**Step 1: add the Cargo features.**

<!-- patch: T10-features -->
~~~~diff
diff --git a/Cargo.lock b/Cargo.lock
index efa4de0..4b51798 100644
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -26,6 +26,7 @@ dependencies = [
  "rcgen",
  "reqwest",
  "rsa",
+ "rustls",
  "scrypt",
  "secrecy",
  "serde",
@@ -974,6 +975,7 @@ dependencies = [
  "lru-cache",
  "parking_lot",
  "rand",
+ "ring",
  "rustls-pki-types",
  "thiserror",
  "time",
@@ -2139,6 +2141,7 @@ checksum = "4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f"
 dependencies = [
  "aws-lc-rs",
  "once_cell",
+ "ring",
  "rustls-pki-types",
  "rustls-webpki",
  "subtle",
diff --git a/Cargo.toml b/Cargo.toml
index 70882c8..086e75d 100644
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -9,6 +9,13 @@ license = "Apache-2.0"
 # the key.
 rust-version = "1.101"
 
+# Exactly one TLS provider is used. `tls-ring` is for targets that cannot build
+# aws-lc (the MIPS releases); with both enabled, aws-lc wins.
+[features]
+default = ["tls-aws-lc"]
+tls-aws-lc = ["reqwest/rustls", "rustls/aws_lc_rs", "hickory-resolver/dnssec-aws-lc-rs"]
+tls-ring = ["rustls/ring", "hickory-resolver/dnssec-ring"]
+
 [dependencies]
 anyhow = "1"
 base64 = "0.23"
@@ -18,7 +25,7 @@ zeroize = "1"
 clap = { version = "4.6", features = ["derive", "env"] }
 ed25519-dalek = { version = "3", features = ["pkcs8", "pem", "rand_core", "zeroize"] }
 hmac = "0.13"
-hickory-resolver = { version = "0.26", default-features = false, features = ["tokio", "system-config", "dnssec-aws-lc-rs"] }
+hickory-resolver = { version = "0.26", default-features = false, features = ["tokio", "system-config"] }
 getrandom = { version = "0.4", features = ["sys_rng"] }
 p256 = { version = "0.14", features = ["ecdsa", "pem"] }
 p384 = { version = "0.14", features = ["ecdsa", "pem"] }
@@ -27,7 +34,8 @@ pem = "4"
 pkcs8 = { version = "0.11", features = ["encryption"] }
 rand_core = "0.10"
 rcgen = "0.14"
-reqwest = { version = "0.13", default-features = false, features = ["rustls", "http2", "json"] }
+reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider", "http2", "json"] }
+rustls = { version = "0.23", default-features = false, features = ["std", "tls12"] }
 rsa = { version = "0.10", features = ["pkcs1v15"] }
 scrypt = "0.12"
 serde = { version = "1", features = ["derive"] }
~~~~

```sh
bash .git/p0.sh apply T10-features
cargo test --locked --no-default-features --features tls-ring --target-dir target/ring 2>&1 | grep -E 'No rustls|test result' | sort | uniq -c
```

**Expected: it FAILS.** This builds everything again, which takes a minute or more:

```text
15 No rustls crypto provider is configured.
 1 test result: FAILED. 255 passed; 15 failed
```

**Step 2: install the provider.**

<!-- patch: T10-green -->
~~~~diff
diff --git a/src/client/http_transport.rs b/src/client/http_transport.rs
index 73d9764..2e4bb77 100644
--- a/src/client/http_transport.rs
+++ b/src/client/http_transport.rs
@@ -53,6 +53,21 @@ impl reqwest::dns::Resolve for SsrfSafeResolver {
     }
 }
 
+#[cfg(not(any(feature = "tls-aws-lc", feature = "tls-ring")))]
+compile_error!("enable one TLS provider feature: `tls-aws-lc` (default) or `tls-ring`");
+
+/// Make the compiled-in TLS provider the process default. Without one, reqwest
+/// panics when a client is built.
+fn install_tls_provider() {
+    #[cfg(feature = "tls-aws-lc")]
+    let provider = rustls::crypto::aws_lc_rs::default_provider();
+    #[cfg(all(feature = "tls-ring", not(feature = "tls-aws-lc")))]
+    #[expect(deprecated, reason = "ring is the only provider that builds for MIPS")]
+    let provider = rustls::crypto::ring::default_provider();
+    // An error means that a provider is already installed.
+    let _ = provider.install_default();
+}
+
 /// Build a `reqwest::Client` with the project's standard headers, timeouts,
 /// redirect policy and TLS settings. Centralizing this prevents drift
 /// between `AcmeClient::new` and ad-hoc HTTP calls (e.g. `list-profiles`).
@@ -67,6 +82,7 @@ pub(crate) fn build_http_client(
     connect_timeout_secs: u64,
     network: super::net_policy::NetworkPolicy,
 ) -> Result<reqwest::Client> {
+    install_tls_provider();
     reqwest::Client::builder()
         .user_agent(USER_AGENT_VALUE)
         .connect_timeout(std::time::Duration::from_secs(connect_timeout_secs))
~~~~

```sh
bash .git/p0.sh apply T10-green
cargo test --locked --no-default-features --features tls-ring --target-dir target/ring 2>&1 | tail -n 3
cargo clippy --locked --no-default-features --features tls-ring --target-dir target/ring --all-targets -- -D warnings 2>&1 | tail -n 2
cargo tree --locked --no-default-features --features tls-ring -i aws-lc-rs 2>&1 | head -n 1
```

**Expected: it PASSES:** `270 passed; 0 failed`, then `Finished`, then `did not match any packages`.

Do not remove `#[expect(deprecated)]`: rustls marks `ring` as deprecated because it has no post-quantum support, and CI treats warnings as errors.

Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `270 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'fix: install a TLS provider, and add the tls-ring feature for MIPS' && git log --oneline -1
```

---

## Task 11: build and test that feature in CI

Plan: 0a. Files: `.github/workflows/release-mips.yaml`, `.github/workflows/rust.yaml`.

Replaces the build-time patch script with the new feature, and adds a CI job that runs both test suites with it.

**Step 1: change the workflows.**

<!-- patch: T11 -->
~~~~diff
diff --git a/.github/workflows/release-mips.yaml b/.github/workflows/release-mips.yaml
index 37fda51..1325dd5 100644
--- a/.github/workflows/release-mips.yaml
+++ b/.github/workflows/release-mips.yaml
@@ -10,11 +10,9 @@ name: Release (MIPS)
 # ring-only in the shared build, changing every existing leg. Instead this file is
 # fully self-contained and the main release.yaml stays byte-for-byte unchanged.
 #
-# WHY THE SOURCE IS PATCHED AT BUILD TIME: the committed repo keeps the full
-# aws-lc-rs stack on stable (unchanged for all other targets). The ring-only
-# escape hatch (hickory dnssec-ring, reqwest rustls-no-provider + explicit
-# rustls{ring}) is applied here, in-workflow, by a drift-guarded patch script —
-# the working tree is never mutated in git.
+# HOW ring IS SELECTED: `--no-default-features --features tls-ring` (Cargo.toml).
+# The `test-tls-ring` job in rust.yaml runs the test suites with the same
+# features on x86_64, because nothing here executes the MIPS binaries.
 #
 # Both binaries are static, soft-float, stripped MIPS32r2 ELFs suitable for
 # dropping into /opt/bin on Entware devices (Keenetic, OpenWRT, etc.).
@@ -66,45 +64,13 @@ jobs:
         with:
           ref: ${{ inputs.tag || github.ref }}
 
-      - name: Apply ring-only crypto patch (build-time only, drift-guarded)
-        # Switches the crypto graph to ring-only for this MIPS build. Each edit
-        # asserts the expected upstream line exists first, so an unnoticed
-        # Cargo.toml bump fails the build loudly instead of silently producing
-        # the wrong crypto backend. The nightly toolchain needed for -Z build-std
-        # is installed explicitly in the build step, not via a toolchain file.
+      - name: Refuse tags without the tls-ring feature
+        # Their MIPS builds have no TLS provider and panic on first network use.
         run: |
-          python3 - Cargo.toml <<'PYEOF'
-          import sys
-          CARGO = sys.argv[1]
-
-          def patch(path, edits, inserts=()):
-              text = open(path, encoding="utf-8").read()
-              for old, new in edits:
-                  if old not in text:
-                      sys.exit(f"PATCH-DRIFT: expected line not found in {path}:\n  {old}")
-                  text = text.replace(old, new, 1)
-              for marker, line in inserts:
-                  if line in text:
-                      sys.exit(f"PATCH-DRIFT: insert target already present in {path}:\n  {line}")
-                  if marker not in text:
-                      sys.exit(f"PATCH-DRIFT: insert anchor not found in {path}:\n  {marker}")
-                  text = text.replace(marker, marker + "\n" + line, 1)
-              open(path, "w", encoding="utf-8").write(text)
-
-          HICKORY_OLD = 'features = ["tokio", "system-config", "dnssec-aws-lc-rs"] }'
-          HICKORY_NEW = 'features = ["tokio", "system-config", "dnssec-ring"] }'
-          REQWEST_OLD = 'reqwest = { version = "0.13", default-features = false, features = ["rustls", "http2", "json"] }'
-          REQWEST_NEW = 'reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider", "http2", "json"] }'
-          RUSTLS_LINE = 'rustls = { version = "0.23", default-features = false, features = ["std", "tls12", "ring"] }'
-
-          patch(CARGO, edits=[(HICKORY_OLD, HICKORY_NEW), (REQWEST_OLD, REQWEST_NEW)], inserts=[(REQWEST_NEW, RUSTLS_LINE)])
-
-          cargo = open(CARGO, encoding="utf-8").read()
-          for needle, where in [(HICKORY_NEW, cargo), (REQWEST_NEW, cargo), (RUSTLS_LINE, cargo)]:
-              if needle not in where:
-                  sys.exit(f"PATCH-VERIFY-FAILED: {needle}")
-          print("PATCH-OK")
-          PYEOF
+          if ! grep -q '^tls-ring = ' Cargo.toml; then
+            echo "::error::tag predates tls-ring; MIPS rebuild not supported"
+            exit 1
+          fi
 
       - name: Build combined toolchain image (rust:1.101-trixie + muslcc soft-float)
         # The muslcc gcc driver locates cc1 and its sysroot via paths RELATIVE to the
@@ -174,7 +140,7 @@ jobs:
               export TARGET_CC="$CC_BIN"
               export TARGET_AR="$AR_BIN"
 
-              cargo "+${NIGHTLY}" build --release --target "$SCRIPT_TARGET" -Z build-std=std,panic_abort
+              cargo "+${NIGHTLY}" build --release --target "$SCRIPT_TARGET" --no-default-features --features tls-ring -Z build-std=std,panic_abort
             '
 
       - name: Verify ELF (static, MIPS, soft-float, correct endianness)
diff --git a/.github/workflows/rust.yaml b/.github/workflows/rust.yaml
index a592687..6cf8bf8 100644
--- a/.github/workflows/rust.yaml
+++ b/.github/workflows/rust.yaml
@@ -163,6 +163,42 @@ jobs:
           path: target/release/acme-client-rs
           retention-days: 1
 
+  # The MIPS releases use ring instead of aws-lc and are never executed in CI.
+  # This runs the same feature set natively.
+  test-tls-ring:
+    name: Build & Test (tls-ring, as in the MIPS releases)
+    runs-on: ubuntu-26.04
+    env:
+      CARGO_BUILD_WARNINGS: deny
+    steps:
+      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
+
+      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # master, resolved 2026-12-29
+        with:
+          toolchain: stable
+
+      - name: aws-lc is not in the dependency tree
+        run: |
+          for crate in aws-lc-rs aws-lc-sys; do
+            out=$(cargo tree --locked --no-default-features --features tls-ring -i "$crate" 2>&1) || true
+            echo "$out"
+            grep -q "did not match any packages" <<<"$out"
+          done
+
+      - name: Run tests
+        run: cargo test --locked --no-default-features --features tls-ring
+
+      - name: Build release binary
+        run: cargo build --locked --release --no-default-features --features tls-ring
+
+      - name: Install Podman
+        run: sudo apt update && sudo apt install -y podman
+
+      - name: Run test suite against Pebble
+        run: |
+          chmod +x tests/test-podman.sh tests/test.sh
+          ./tests/test-podman.sh --no-build
+
   # Native arm64 coverage for Raspberry Pi 3/4/5 (64-bit OS) and other
   # aarch64 hosts. Build+test only: the x86 build-linux job keeps the sole
   # acme-client-rs-linux artifact consumed by integration-test.
~~~~

```sh
bash .git/p0.sh apply T11
python3 -c "import yaml; [yaml.safe_load(open('.github/workflows/'+f)) for f in ('rust.yaml','release-mips.yaml')]; print('YAML OK')"
```

**Expected:** `YAML OK`. If Python has no `yaml` module, say so in your report and go on.

Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `270 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'ci: build MIPS releases with tls-ring and test it natively' && git log --oneline -1
```

---

## Task 12: Pebble tests, help text and changelog

Plan: TC-89, TC-90 and the documentation parts of 0a to 0f. Files: `tests/test.sh`, `src/cli.rs`, the three READMEs, `CHANGELOG.md`.

**Step 1: apply both patches.**

<!-- patch: T12-tests -->
~~~~diff
diff --git a/tests/test.sh b/tests/test.sh
index 8c380b2..650809f 100644
--- a/tests/test.sh
+++ b/tests/test.sh
@@ -2363,6 +2363,48 @@ else
   pass "finalize rejected without --key-output"
 fi
 
+# ── TC-89: renewal without --force replaces the certificate and its key ─────
+
+log_test "89" "Renewal without --force replaces the certificate and its key"
+RENEW_CERT="${WORK_DIR}/tc89-cert.pem"
+RENEW_KEY="${WORK_DIR}/tc89-key.pem"
+RENEW_ARGS=(--account-key "${ACCT_KEY}" run --challenge-type http-01 --http-port 5002
+  --cert-output "${RENEW_CERT}" --key-output "${RENEW_KEY}" --days 9999 "${SINGLE_DOMAIN}")
+if acme "${RENEW_ARGS[@]}" >/dev/null 2>&1; then
+  SERIAL_BEFORE=$(openssl x509 -in "${RENEW_CERT}" -noout -serial)
+  if OUTPUT=$(acme "${RENEW_ARGS[@]}" 2>&1); then
+    SERIAL_AFTER=$(openssl x509 -in "${RENEW_CERT}" -noout -serial)
+    CERT_PUB=$(openssl x509 -in "${RENEW_CERT}" -noout -pubkey)
+    KEY_PUB=$(openssl pkey -in "${RENEW_KEY}" -pubout)
+    if [[ "${SERIAL_BEFORE}" != "${SERIAL_AFTER}" ]] && [[ "${CERT_PUB}" == "${KEY_PUB}" ]]; then
+      pass "Certificate renewed and the new key matches it"
+    else
+      fail "89" "Certificate not renewed, or the key does not match it"
+    fi
+  else
+    fail "89" "Renewal without --force failed"
+    echo "  Output: ${OUTPUT}"
+  fi
+else
+  fail "89" "First issuance failed"
+fi
+
+# ── TC-90: certificate for an IP address only ───────────────────────────────
+
+log_test "90" "Certificate for an IP address only"
+IP_CERT="${WORK_DIR}/tc90-cert.pem"
+if OUTPUT=$(acme --account-key "${ACCT_KEY}" run --challenge-type http-01 --http-port 5002 \
+  --cert-output "${IP_CERT}" --key-output "${WORK_DIR}/tc90-key.pem" 127.0.0.1 2>&1); then
+  if openssl x509 -in "${IP_CERT}" -noout -ext subjectAltName | grep -q "IP Address:127.0.0.1"; then
+    pass "IP address is in the SAN extension"
+  else
+    fail "90" "IP address missing from the SAN extension"
+  fi
+else
+  fail "90" "Order for an IP address failed"
+  echo "  Output: ${OUTPUT}"
+fi
+
 # ═════════════════════════════════════════════════════════════════════════════
 # Summary
 # ═════════════════════════════════════════════════════════════════════════════
~~~~

<!-- patch: T12-docs -->
~~~~diff
diff --git a/CHANGELOG.md b/CHANGELOG.md
index 15d0296..09ee1ff 100644
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -8,6 +8,36 @@ and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0
 Tags are bare semver (e.g. `2.2.2`, no `v` prefix). Releases prior to 2.2.0
 are documented only in git history and GitHub releases.
 
+## [Unreleased]
+
+### Changed
+
+- **The default certificate key is now ECDSA P-384** (`ec-p384`). Some old
+  devices support only P-256; pass `--cert-key-algorithm ec-p256` for them.
+  Users of 2.5.4 already got P-384 keys by default, see below.
+- A renewal replaces the private key without `--force`. Fresh issuance still
+  refuses to overwrite an existing key.
+- `run` checks that both output files can be written before it orders a
+  certificate, and refuses `--key-output` paths that are a symlink or the
+  account key.
+
+### Fixed
+
+- **MIPS binaries crashed on first network use** with "No rustls crypto provider
+  is configured". They are now built with the new `tls-ring` Cargo feature.
+- **`--cert-key-algorithm ec-p256` created P-384 keys in 2.5.4.** Only 2.5.4 is
+  affected.
+- **Renewal without `--force` ordered a certificate and then discarded it**
+  because the old key file existed.
+- With `--ari`, a renewal no longer keeps failing with `alreadyReplaced` after
+  an earlier run lost its certificate; it orders once more without `replaces`.
+- If the certificate cannot be saved, the old certificate and key are restored.
+  On first issuance the new key is kept and the error shows the command that
+  downloads the certificate.
+- IP addresses and names longer than 64 bytes are no longer put in the CSR
+  common name. Let's Encrypt rejects an IP address there.
+- ACME servers whose directory has no `revokeCert` now work.
+
 ## [2.5.4] - 2026-12-29
 
 ### Changed
diff --git a/README-IMAGE.md b/README-IMAGE.md
index c2e1aad..1a4657c 100644
--- a/README-IMAGE.md
+++ b/README-IMAGE.md
@@ -1101,7 +1101,7 @@ Global options can be placed before or after the subcommand.
 | `--reissue-on-mismatch` | `false` | Allow reissuance when requested domains differ from the existing cert's SANs |
 | `--print-cert` | `false` | Print the issued certificate PEM to stdout after saving |
 | `--profile <NAME>` | - | Certificate profile to request (draft-ietf-acme-profiles-01) |
-| `--force` | `false` | Overwrite the `--key-output` file if it already exists |
+| `--force` | `false` | Overwrite the `--key-output` file even if there is no certificate at `--cert-output` (default: refuse to clobber an existing private key). A renewal replaces the key without this flag; use `--reuse-key` to keep the key. A key file that is itself a bind mount cannot be replaced: mount its directory instead |
 
 ### Key Rollover (RFC 8555 §7.3.5)
 
diff --git a/README.RUS.md b/README.RUS.md
index 970b5dc..8d96b3d 100644
--- a/README.RUS.md
+++ b/README.RUS.md
@@ -1351,7 +1351,7 @@ PEBBLE_VA_ALWAYS_VALID=1 pebble -config ./test/config/pebble-config.json
 | `--reissue-on-mismatch` | `false` | Разрешить перевыпуск при несовпадении запрошенных доменов с SAN существующего сертификата (по умолчанию: пропуск с предупреждением) |
 | `--print-cert` | `false` | Вывести PEM выпущенного сертификата в stdout после сохранения в файл |
 | `--profile <NAME>` | - | Профиль сертификата (draft-ietf-acme-profiles-01). Используйте `list-profiles` для просмотра доступных вариантов. |
-| `--force` | `false` | Перезаписать файл `--key-output`, если он уже существует (по умолчанию: не затирать существующий закрытый ключ) |
+| `--force` | `false` | Перезаписать файл `--key-output`, даже если сертификата в `--cert-output` нет (по умолчанию: не затирать существующий закрытый ключ). При продлении ключ заменяется и без этого флага; чтобы сохранить ключ, используйте `--reuse-key`. Файл ключа, который сам является bind-монтированием, заменить нельзя: монтируйте его каталог |
 | `--generate-account-key-if-missing` | `false` | Создать ключ аккаунта по пути `--account-key`, если такого файла нет, и продолжить выпуск. Позволяет свернуть шаг `generate-key` в одну команду для контейнеров и CI. Существующий ключ используется без изменений. |
 | `--account-key-algorithm <ALG>` | `es256` | Алгоритм ключа, создаваемого через `--generate-account-key-if-missing`: `es256`, `es384`, `es512`, `rsa2048`, `rsa4096`, `ed25519`. Игнорируется, если ключ уже существует. |
 
diff --git a/README.md b/README.md
index 542adb3..df496e9 100644
--- a/README.md
+++ b/README.md
@@ -1380,7 +1380,7 @@ Global options can be placed before or after the subcommand.
 | `--reissue-on-mismatch` | `false` | Allow reissuance when requested domains differ from the existing certificate's SANs (default: skip with warning) |
 | `--print-cert` | `false` | Print the issued certificate PEM to stdout after saving to file |
 | `--profile <NAME>` | - | Certificate profile to request (draft-ietf-acme-profiles-01). Use `list-profiles` to see available options. |
-| `--force` | `false` | Overwrite the `--key-output` file if it already exists (default: refuse to clobber an existing private key) |
+| `--force` | `false` | Overwrite the `--key-output` file even if there is no certificate at `--cert-output` (default: refuse to clobber an existing private key). A renewal replaces the key without this flag; use `--reuse-key` to keep the key. A key file that is itself a bind mount cannot be replaced: mount its directory instead |
 | `--generate-account-key-if-missing` | `false` | Generate the account key at `--account-key` if that file does not exist, then proceed with issuance. Folds the `generate-key` bootstrap into a single command for containers and CI. An existing key is reused unchanged. |
 | `--account-key-algorithm <ALG>` | `es256` | Algorithm for the key created by `--generate-account-key-if-missing`: `es256`, `es384`, `es512`, `rsa2048`, `rsa4096`, `ed25519`. Ignored if the key already exists. |
 
diff --git a/src/cli.rs b/src/cli.rs
index 5ac142b..2b51103 100644
--- a/src/cli.rs
+++ b/src/cli.rs
@@ -691,7 +691,7 @@ pub(crate) struct RunArgs {
     /// Certificate profile (draft-ietf-acme-profiles-01)
     #[arg(long, env = "ACME_PROFILE")]
     pub(crate) profile: Option<String>,
-    /// Overwrite the private key file if it already exists.
+    /// Overwrite the private key file even if there is no certificate yet. A renewal replaces the key without this flag.
     #[arg(long)]
     pub(crate) force: bool,
     /// If the account key file (--account-key) does not exist, generate a
diff --git a/tests/test.sh b/tests/test.sh
old mode 100644
new mode 100755
~~~~

```sh
bash .git/p0.sh apply T12-tests
bash .git/p0.sh apply T12-docs
bash -n tests/test.sh && bash tests/lint-output-safety.sh
```

**Expected:** `OK: tests/test.sh has 43 unsafe OUTPUT sites (frozen budget: 43)`.

Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `270 passed; 0 failed`:

```sh
bash .git/p0.sh check
```

**Commit.**

```sh
git commit -q -m 'docs: describe the renewal, key and MIPS fixes; add TC-89 and TC-90' && git log --oneline -1
```

---

## Final check

**Step 1: the full suite against the Pebble test CA**, with both TLS providers. It needs Podman and the free ports 14000, 15000 and 8055, and takes about 10 minutes.

```bash
cargo build --locked --release
bash -c 'chmod +x tests/test.sh; bash tests/test-podman.sh --no-build' 2>&1 | grep -aE 'FAIL|Passed:|Failed:'
cargo build --locked --release --no-default-features --features tls-ring --target-dir target/ring
cp target/ring/release/acme-client-rs target/release/acme-client-rs
bash -c 'chmod +x tests/test.sh; bash tests/test-podman.sh --no-build' 2>&1 | grep -aE 'FAIL|Passed:|Failed:'
```

**Expected, twice:** `Passed: 141` and `Failed: 0`. With the old code, TC-89 fails with "Renewal without --force failed". TC-90 passes with the old code too, because Pebble accepts an IP address in the common name; the proof for that fix is in Task 2.

`chmod` changes the file mode of `tests/test.sh`. Do not commit that: run `git restore tests/test.sh`.

**Step 2: report** the 12 commits (`git log --oneline 53302d2..`), the two Pebble results, and everything you noticed but did not change. Then stop.

## For the maintainer

- **Before the release:** push the branch, then run `gh workflow run release-mips.yaml --ref fix/phase-0`. A run without a tag publishes nothing. The new `test-tls-ring` job has never run on GitHub.
- **Release all tasks together.** Tasks 1 and 9 belong together, and so do Tasks 5 and 6.
- **Checked on emulated MIPS** (little-endian, QEMU, optimisations reduced to build faster): 2.5.4 panics with "No rustls crypto provider is configured" on `list-profiles`; with these tasks applied, `run` issues a P-384 certificate from Pebble.
- **Not checked:** real MIPS devices, big-endian MIPS, the new tests on Windows, and an IP address order against Let's Encrypt.
