# Post-quantum support: implementation plan

For the implementing agent. Revision 3, 2026-12-29. Baseline commit `0d8810b`, version 2.5.3.
This replaces earlier revisions and merges the Deepseek readiness note after checking it (section 1a). Ignore older advice to use rcgen's `aws_lc_rs` feature.

**Evidence labels.** [ran] = executed in a throwaway copy. [source] = read in code or a spec. [open] = not established; the plan says how to settle it. Anything labelled [ran] was a prototype: write production code from this plan, with the repo's strict lints.

## 0. Working rules

- Read `AGENTS.md` and `RUST_GUIDELINES.md` first. One branch and PR per phase. Commit, push and tag only when the user asks.
- Clippy denies `unwrap`, `expect`, `panic`, slice indexing and wildcard enum arms. Print with `outln!`. Pass CA-supplied text through `sanitize`. Annotate each async fn `// cancel-safe:` or `// NOT cancel-safe:` as existing code does.
- Write the failing test first for every item marked **regression**.
- Never print or log private keys or seeds.
- Before phase 3, recheck the MTC draft revision and Boulder issues #9125 and #9126.

**Checks for every PR**
```
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo deny check && cargo vet --locked
tests/lint-output-safety.sh && python3 tests/lint-docs.py
tests/test-podman.sh
```
Also update README.md, README.RUS.md, README-IMAGE.md, PARAMETER-FLOW.md, TESTING.md, `acme-client-rs.toml.example` and CHANGELOG.md where behaviour changes. New integration tests start at TC-89.

## 1. Decisions

Made by the user:

| # | Decision |
|---|---|
| D1 | Default certificate key becomes `ec-p384` |
| D2 | Landmark certificates are fetched automatically |
| D3 | The certificate hook runs again when a landmark certificate arrives |

Made in this plan, with reasons:

| # | Decision | Reason |
|---|---|---|
| D4 | Use RustCrypto `ml-dsa` for keys and `x509-cert` for ML-DSA CSRs | rcgen has ML-DSA only with `aws-lc-rs`, which the MIPS releases exclude [source] |
| D5 | ML-DSA certificate keys come **before** MTC | Boulder checks MTC orders against a separate key policy; its `config-next` allows only ML-DSA-44 [source] |
| D6 | An unadvertised profile stays a warning | The draft says SHOULD NOT, and allows privately agreed profiles and mass-revocation replacements. A hard stop could block renewals |
| D7 | No "wait for landmark" mode | Optional in the draft, and it conflicts with not delaying deployment |
| D8 | ML-DSA is opt-in | I found no independent audit of `ml-dsa` [open] |

**Not in scope:** draft-vicente (declared patents), draft-giron (expired), composite or hybrid certificate keys, SLH-DSA (rcgen, Pebble and Boulder's key policy do not offer it [source]), ML-KEM certificate keys, verifying MTC proofs, web server configuration.

## 1a. Where the code stands today

The Deepseek note and this review agree on the current state. Each row was rechecked against `0d8810b`.

| Area | State | Correction to the Deepseek note |
|---|---|---|
| Certificate keys, `--reuse-key` | `ec-p256`, `ec-p384`, `ed25519` only | None |
| Account keys | ES256, ES384, ES512, RSA 2048/4096, Ed25519 only | None |
| CLI, config, docs | No post-quantum references | None |
| TLS key exchange | X25519MLKEM768 offered first, classical fallback | Not on MIPS: the `ring` provider has no ML-KEM or ML-DSA [source] |
| TLS server certificates | ML-DSA-44/65/87 verified | Confirmed by a live handshake [ran]. Not with `--insecure`, and not on MIPS |
| No custom `CryptoProvider` | True | This is also why the MIPS dependency set panics (0a) |

Two of its conclusions are **not** adopted:

- *"Enable rcgen's `aws_lc_rs` backend."* This fails for the MIPS releases, which exclude `aws-lc-rs` (D4).
- *"Account keys are the larger gap."* The account key and certificate key are independent: an ES256 account obtained ML-DSA-65 and ML-DSA-87 certificates from Pebble. [ran] Account keys are phase 4. The CA-side limit it names is real, and D5 covers it.

It does not cover MTCs, profiles, renewal or the phase 0 bugs.

## 2. Phases

| Phase | Delivers | Needs |
|---|---|---|
| 0 | Fixes for three existing bugs | none |
| 1 | PEM parsing by label, `invalidProfile` | none |
| 2 | ML-DSA core and certificate keys | 0 |
| 3 | MTC download, properties, landmark certificates, renewal | 1, 2 |
| 4 | ML-DSA account keys | 2 |
| 5 | P-384 default, post-quantum-only TLS option | 0 |

Let's Encrypt aims for early February 2027 with no firm date. Phases 0 to 3 are the path to that. Phase 4 is not required to get an MTC.

---

## Phase 0: existing bugs that block this work

### 0a. The MIPS dependency set panics on first network use

`release-mips.yaml` switches reqwest to `rustls-no-provider`, but nothing in `src/` installs a provider. A host build with those same dependencies panics with "No rustls crypto provider is configured"; `--version` still works. [ran] Not run on MIPS hardware, but the cause is not architecture-specific, so assume the current MIPS releases are affected.

**Change**
- `Cargo.toml` [ran]:
  ```toml
  [features]
  default    = ["tls-aws-lc"]
  tls-aws-lc = ["reqwest/rustls", "rustls/aws_lc_rs", "hickory-resolver/dnssec-aws-lc-rs"]
  tls-ring   = ["rustls/ring", "hickory-resolver/dnssec-ring"]
  ```
  Base dependencies: reqwest with `rustls-no-provider,http2,json`; hickory with `tokio,system-config`; `rustls = { version = "0.23", default-features = false, features = ["std","tls12"] }`.
- New `src/client/crypto_provider.rs` with `ensure_installed()`. It returns if a provider exists, otherwise installs aws-lc if `tls-aws-lc` is on, else ring. Losing an install race is not an error. Call it from `build_http_client`. With neither feature, use `compile_error!`.
- With both features on (`--all-features` in CI), aws-lc wins. This compiles. [ran]
- `release-mips.yaml`: delete the Python patch step and build with `--no-default-features --features tls-ring`.

| Test | Kind | Pass condition |
|---|---|---|
| Whole unit suite with `--no-default-features --features tls-ring` | new CI job | Passes (prototype: 250 passed [ran]) |
| Pebble suite with that binary | same CI job | Issues a certificate. **Regression** |
| `aws-lc` absent from the ring dependency tree | same CI job | `cargo tree -i aws-lc-rs` finds nothing [ran] |

### 0b. Renewal without `--force` orders a certificate, then discards it

`persist_private_key` refuses to overwrite the key unless `--force` is set, and runs after issuance. The README cron example has no `--force`. Reproduced: the CA issued a second certificate, the client exited with an error, and the old certificate stayed. [ran] Repeated runs would use up rate limits. The comment in `preflight::run` shows overwriting on renewal was intended.

**Change:** in `run`, allow the overwrite when `cert_output` already existed at the start and the decision is `Renew` or `Reissue`. Record this in `RunContext` (for example `replacing_existing: bool`). Fresh issuance and `finalize` keep the refusal.

| Test | Kind | Pass condition |
|---|---|---|
| `renewal_overwrites_existing_key_without_force` | mock | New key and certificate match. **Regression** |
| `fresh_issue_still_refuses_existing_key` | mock | Error before any `newOrder` |
| TC-89 | Pebble | Issue, then `--days 9999` without `--force`: serial changes |

### 0c. An IP address in the common name

`build_csr_with_keypair` copies the first name into the CN. Boulder rejects any CSR with an IP address there. [source]

**Change:** one shared helper `csr_common_name(domains) -> Option<&str>`: the first DNS name of at most 64 bytes, otherwise no CN. Use it for rcgen and, in phase 2, ML-DSA. The CN otherwise keeps today's value.

| Test | Kind | Pass condition |
|---|---|---|
| `csr_ip_only_has_empty_subject` | unit | No CN; IP in SAN. **Regression** |
| `csr_ip_then_dns_uses_dns_cn` | unit | CN is the DNS name |
| `csr_long_first_name_skipped` | unit | No CN over 64 bytes |
| TC-90 | Pebble | IP-only order issues (empty subject accepted for an ML-DSA CSR [ran]) |

---

## Phase 1: PEM parsing and profile errors

### 1a. Read certificates by label

`pem::parse` takes the first block whatever its label. With `CERTIFICATE PROPERTIES` first, an 89-day certificate was not recognised and the client ordered another. [ran]

New `src/cert_pem.rs`:
```rust
pub(crate) struct CertBundle { properties: Option<Vec<u8>>, chain: Vec<Vec<u8>>, raw: String }
impl CertBundle {
    pub(crate) fn parse(pem: &str) -> Result<Self>;  // error without a CERTIFICATE block
    pub(crate) fn leaf_der(&self) -> Result<&[u8]>;
    pub(crate) fn chain_pem(&self) -> String;        // no properties; returns `raw` if there were none
    pub(crate) fn full_pem(&self) -> &str;           // exactly as received
}
```
Properties are valid only as the first block and once. Ignore other labels. Keep the order.

Replace first-block parsing in `cert_days_remaining`, `cert_san_identifiers`, `cmd_revoke`, `cmd_renewal_info` and `load_ari_certificate_and_client`, then remove `pem_to_der`. Leave private-key parsing alone.

### 1b. `invalidProfile`

- Add `InvalidProfile` to `AcmeErrorType`, in every match and test table.
- The error can come from `newOrder` **or** `finalize`. In both, add the advertised names to the message.
- Extend the existing warning in `order_step::place` and `cmd_order` to cover a server that advertises no profiles (D6). Move the duplicated check into one helper.
- Warn if the returned `order.profile` differs from the request.
- Change draft references from -01 to -03. Descriptions may now be URLs, including `data:` URLs: print them sanitised, never fetch them.

| Test | Kind | Pass condition |
|---|---|---|
| `bundle_properties_first_returns_leaf` | unit | Leaf is the first CERTIFICATE |
| `bundle_plain_chain_is_byte_identical` | unit | `chain_pem` equals the input |
| `bundle_rejects_{no_cert,two_property_blocks,late_properties}` | unit | Error |
| `bundle_never_panics` | proptest | Ok or Err |
| `renewal_skips_with_properties_first` | mock | No `newOrder`. **Regression** |
| `ari_and_revoke_use_leaf_with_properties` | mock | Correct certID and payload |
| `invalid_profile_urn_roundtrip` | unit | Known variant |
| `invalid_profile_at_{new_order,finalize}_lists_names` | mock | Names in the message |
| `unadvertised_profile_warns_and_continues` | mock | One `newOrder` sent |
| `profile_mismatch_warns` | mock | Order continues |
| TC-91, TC-92 | Pebble | `shortlived` issues; `nope` gives the new message |

---

## Phase 2: ML-DSA core and certificate keys

**Dependencies:** `ml-dsa = { version = "0.1.3", features = ["zeroize"] }`, `x509-cert = { version = "0.3.2", features = ["builder"] }`, and direct `signature` 3 and `spki` 0.8 if needed. Do not go below `ml-dsa` 0.1.0: pre-releases have advisories, including RUSTSEC-2025-0144. Both crates pass `cargo check` for mips and mipsel musl. [ran]

### 2a. `src/mldsa.rs`, the only module that uses `ml_dsa`

- Generate from a 32-byte `getrandom` seed held in `Zeroizing`. Key types are `ZeroizeOnDrop`. [ran]
- Sign with `expanded_key().sign_randomized(msg, b"", &mut getrandom::SysRng)`. [ran] Use deterministic signing only for test vectors.
- Decode PKCS#8 private keys by the first byte, as RFC 9881 section 6 says:

  | Byte | Form | Action |
  |---|---|---|
  | `0x80` | Seed | Load |
  | `0x30` | Seed and expanded key | Load from the seed. This is OpenSSL's default; `ml-dsa` alone cannot read it [ran] |
  | `0x04` | Expanded only | Refuse: "no seed; export the key with a seed" |

  Refuse algorithm parameters, seeds not 32 bytes, and trailing data. Do not compare the expanded key: the crate's API for that is deprecated.
- Always write the seed form.

### 2b. Certificate keys

- `CertKeyAlgorithm`: add `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`. Update the message in `cli_config.rs`, help text in `cli.rs` and comments in `config.rs`.
- Add `enum CertKey { Classic(rcgen::KeyPair), MlDsa(...) }`. `load_keypair_from_pem_file` returns it, choosing by algorithm OID; `build_csr_with_keypair` accepts it. This gives `--reuse-key` support, which the prototype did not have.
- Build the CSR with `x509_cert::builder::RequestBuilder` and a `SubjectAltName` extension. It matched rcgen's subject and SANs for DNS, punycode and IPv6 names. [ran]
- `encrypt_private_key` works unchanged on ML-DSA PKCS#8. [ran]
- On `badCSR` or `badPublicKey`, add a key hint. ML-DSA key without an MTC profile: public CAs do not accept it for ordinary certificates. Other key with a profile: MTC profiles may need `--cert-key-algorithm ml-dsa-44`. Never change the key type automatically.

| Test | Kind | Pass condition |
|---|---|---|
| `rfc9964_mldsa44_vector` | unit | Deterministic signature and public key match appendix A.1 [ran] |
| `pkcs8_seed_and_both_load_same_key` | unit | Same public key |
| `pkcs8_refuses_{expanded_only,params,short_seed,trailing}` | unit | Specific error without key bytes |
| `pkcs8_never_panics` | proptest | Ok or Err |
| `randomized_signatures_differ_and_verify` | unit | Both verify |
| `csr_mldsa_{44,65,87}_verifies` | unit | Signature valid; parameters absent |
| `csr_mldsa_names_match_rcgen` | unit | DNS, wildcard, IPv4, IPv6 |
| `classic_csr_unchanged` | unit | Same subject, SANs and algorithm |
| `reuse_key_{classic,mldsa}_keeps_public_key` | unit | Same key after reload |
| `encrypted_mldsa_roundtrip` | unit | Same seed |
| `cert_key_algorithm_names` | unit | All six parse from CLI and config; the error lists all |
| `bad_csr_hint_{mldsa_no_profile,classic_with_profile}` | mock | Right hint |
| TC-93 to TC-95 | Pebble | Each size issues; key matches certificate [ran] |
| TC-96 | Pebble | `--reuse-key` with an OpenSSL default key |
| TC-97 | OpenSSL 3.5+ | `openssl req -verify` on all three [ran] |

---

## Phase 3: Merkle Tree Certificates

### 3a. Download

- `signed_request_inner` takes an optional `Accept`. If the user set a profile, and always for `download-cert`, send:
  `application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.9`
  Handle either response type. Boulder and Pebble currently ignore the header [source], so also accept a plain chain.
- `download_certificate` returns `CertDownload { bundle, optional_alternates: Vec<Url> }`.
- Read every `Link` header value. Match `rel` case-insensitively as a space-separated list containing `acme-optional-alternate`. Resolve relative URLs against the certificate URL. Validate with `validate_acme_url`. Keep at most 8. Skip a bad link with a warning.

### 3b. Property list: `src/cert_properties.rs`

Decode `u16 total`, then entries of `u16 type`, `u16 length`, data. Types: 0 trust anchor ID, 1 trust anchor groups. Reject truncated, trailing, unsorted or duplicate entries. Ignore unknown types, including reserved type 2. Accept an empty list (`AAA=`). If decoding fails, warn, and save only the plain chain.

### 3c. Files

For `--cert-output cert.pem`:

| File | Content |
|---|---|
| `cert.pem` | Standalone chain without properties, so current web servers can load it |
| `cert.properties.pem` | The full standard file: properties, then chain. Only if sent |
| `cert.landmark.pem` | The landmark response as received |
| `cert.landmark.json` | Pending state: `version`, `url`, `leaf_sha256`, `not_before` |

Write each through a temporary file and rename. Order on issuance: key, `cert.pem`, `cert.properties.pem`, delete old landmark files, write the new pending state, report, hook. If there are no new properties, delete the old properties file.

### 3d. Landmark certificates

A landmark certificate normally is not ready at issuance (the server answers 202), so the issuing run only records the URL. It makes no extra request and nothing is delayed.

Later `run` calls:
1. Before `renewal::check`, if `cert.landmark.json` exists and `not_before` has passed, try once, within 30 seconds overall.
2. Build the client with `build_client`. Without `--account-url`, call `lookup_account`, which never registers an account.
3. Send a POST-as-GET with the `Accept` value above.
4. Handle the result:

   | Result | Action |
   |---|---|
   | 200 | Check it, save `cert.landmark.pem` |
   | 202 | Set `not_before` from `Retry-After`, default 1 hour, cap 24 hours |
   | 404, 410 | Warn and delete the state |
   | Other error or timeout | Warn and keep the state |

5. Run `renewal::check`. On `Skip`, if a landmark certificate was just saved, run the hook with `ACME_EVENT=landmark`. Delete the state only after the hook succeeds, so a failed hook is retried. On `Renew` or `Reissue`, skip that hook call.

Checks before saving: the state's `leaf_sha256` matches `cert.pem`; and the public key, serial number and SANs equal those of `cert.pem`. The serial matches because both certificates describe the same log entry. If `leaf_sha256` does not match, delete the state.

A landmark problem never changes the exit code.

**Options:** `--landmark <auto|off>`, config `landmark`, default `auto` (D2). New command `fetch-landmark --cert-output <path>` runs steps 2 to 4 on demand and, unlike `run`, returns an error on failure.

**Hook variables:** `ACME_EVENT` (`issued` or `landmark`), `ACME_CERT_PROPERTIES_PATH`, `ACME_LANDMARK_CERT_PATH`; the last two only when the file exists. Existing variables are unchanged.

**JSON:** still one object per run. Add `properties_path`, `landmark_status` (`none`, `pending`, `ready`, `failed`) and `landmark_path` to the `issued` object and to all three `skip` objects.

### 3e. Renewal

MTCs have no Authority Key Identifier, so `compute_cert_id` fails [ran] and ARI cannot be used. Today `--ari` without `--days` would then renew on **every** run. [source]

**Change:** when the certificate has no Authority Key Identifier and `--days` is not set, renew once less than one third of its lifetime remains. Log this once. With `--days`, use `--days`.

### 3f. Tests

Extend `test_support.rs`: `CapturedRequest` records headers; a `Route` can return a sequence of responses.

Fixtures: see the appendix. x509-parser reads expiry, SANs and serials up to 2^64-1 from them. [ran] They expired on 2026-01-08, so tests needing a valid certificate should prepend a property block to an rcgen certificate.

| Test | Kind | Pass condition |
|---|---|---|
| `properties_draft_vector` | unit | `ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==` decodes: ID 32473.1 and two group patterns |
| `properties_reject_{truncated,trailing,unsorted,duplicate}` | unit | Error |
| `properties_accept_{empty,unknown_type}` | unit | Ok |
| `properties_never_panics` | proptest | Ok or Err |
| `link_header_forms` | unit | Several values, quoting, several `rel`s, relative URLs, cap of 8 |
| `link_private_address_skipped` | mock | Warning; certificate saved |
| `accept_header_only_with_profile` | mock | Exact value; absent otherwise |
| `plain_response_accepted` | mock | Works as today |
| `bad_properties_still_saves_chain` | mock | `cert.pem` saved, warning |
| `issue_records_landmark_without_request` | mock | State written; URL not requested |
| `landmark_202_then_200_across_runs` | mock | Saved on the second try; no `newOrder` or new account |
| `landmark_not_before_respected` | mock | No request before that time |
| `landmark_{404,500,timeout}_exit_zero` | mock | State handled as in the table |
| `landmark_mismatch_refused` | mock | Wrong key, serial or SANs: not saved |
| `landmark_hook_event_and_retry` | mock | Runs once with `landmark`; again next run if it failed |
| `renewal_replaces_landmark_files` | mock | Old files deleted only after the new `cert.pem` is saved |
| `landmark_off_ignores_links` | mock | No state file |
| `mtc_fixture_{expiry,sans,max_serial}` | unit | Correct values |
| `no_aki_ari_uses_lifetime_fallback` | mock | No `newOrder` when fresh. **Regression** |
| `json_single_object_with_new_fields` | mock | One object; old fields unchanged |
| TC-98 | Boulder `config-next`, manual | ML-DSA-44 key with profile `mtcshortlived` issues; second run skips |

**Limits of testing.** Pebble has no MTC support. Boulder `99f7d7c` serves the standalone certificate but not yet properties (#9125) or landmark certificates (#9126). [source] Those paths are tested only against our mock server until a CA offers them. Say so in the README and mark the feature experimental.

---

## Phase 4: ML-DSA account keys

- `src/jws.rs`: `KeyAlgorithm::MlDsa44` (`ml-dsa-44`) and a boxed `KeyInner` variant. Add it to the `assert_zeroize_on_drop` block. Only ML-DSA-44: it is the only size Boulder accepts for accounts.
- Choose ML-DSA by OID before the existing try-each-type loading, in both the DER and PEM paths.
- JWK: `{"kty":"AKP","alg":"ML-DSA-44","pub":"<base64url>"}`. Thumbprint JSON order: `alg`, `kty`, `pub`.
- Add `algorithms: Option<Vec<String>>` to `AcmeError`. For `badSignatureAlgorithm`, show the sanitised list, at most 10 entries, and mention `generate-key` and `key-rollover`. Do not retry or change keys.
- The default stays ES256. `generate-key`, `key-rollover` and `--account-key-algorithm` need no new options.

| Test | Kind | Pass condition |
|---|---|---|
| `rfc9964_thumbprint` | unit | `T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o` for the all-zero seed [ran] |
| `mldsa_account_key_roundtrip_{plain,encrypted}` | unit | Same thumbprint [ran] |
| `existing_account_keys_still_load` | unit | All six types |
| `new_account_akp_jwk_then_kid` | mock | Correct headers |
| `eab_with_mldsa_outer_key` | unit | EAB payload is the AKP JWK |
| `rollover_{es256_to_mldsa,mldsa_to_es256}` | mock | Both signatures verify |
| `bad_signature_algorithm_lists_supported` | mock | Sanitised list; one request |
| Extend TC-20 with `ml-dsa-44` | Pebble | Issues [ran] |
| TC-99, TC-100 | Pebble | Rollover from ES256; revocation [ran] |

---

## Phase 5: defaults and TLS

- **P-384 (D1):** change `defaults::run::CERT_KEY_ALGORITHM`; the CLI and config display both read it. Then fix the tests and documents that name `ec-p256` as the default. Record it in the changelog as a behaviour change: some old devices support only P-256. This default does not work for MTC orders on Boulder (D5), so document the full MTC command.
- **`--require-pq-tls`**, off by default, with config support. In `main`, before any client exists, install a provider whose `kx_groups` keeps only `X25519MLKEM768`. A classical server is then refused and a hybrid one works. [ran] rustls's `ring` provider has no such group [source], so on ring builds exit with a clear error.
- **`--insecure` with an ML-DSA server certificate fails**, because reqwest's no-verify list omits those schemes; verified connections work. [ran] Document it and recommend trusting a private CA instead.

| Test | Kind | Pass condition |
|---|---|---|
| `default_cert_key_is_p384` | unit | CLI and config display agree |
| `explicit_p256_still_works` | unit | P-256 CSR |
| `require_pq_on_ring_errors` | unit, ring job | Clear error |
| TC-101, TC-102 | OpenSSL `s_server` | X25519-only refused; X25519MLKEM768 accepted |

---

## 3. CI

- **Pebble:** `ghcr.io/letsencrypt/pebble@sha256:b436c398c723ca209129218e907a3c3fdcaeab71bc42e5bdef819645ad94ac37` supports ML-DSA accounts and certificate keys. [ran] Pin it in `test-podman.sh`.
- **Ring job:** see 0a. It stands in for MIPS on every PR.
- **OpenSSL tests** need 3.5 or later. If it is missing, fail in CI and skip locally.
- **`cargo vet`** blocks on 12 new packages: `ml-dsa`, `module-lattice`, `shake`, `keccak`, `sponge-cursor`, `x509-cert`, `der_derive`, `flagset`, `sha1`, `tls_codec`, `tls_codec_derive`, `zeroize_derive`. [ran] Exemptions are the user's decision; ask. `cargo deny` licences, bans and advisories pass. [ran]
- **`mutants.yaml`:** add `cert_pem.rs`, `cert_properties.rs` and `mldsa.rs`.

## 4. Traceability

| Requirement | Source | Phase | Main test |
|---|---|---|---|
| Handle `invalidProfile` at order and finalize | profiles-03 §4 | 1b | `invalid_profile_at_*` |
| Do not normally request unadvertised profiles | profiles-03 §4 | 1b | `unadvertised_profile_*` |
| Send `Accept` for the properties format | MTC-09 §9.2, trust-anchor-ids-08 §7.4 | 3a | `accept_header_only_with_profile` |
| Properties first; list sorted without duplicates; ignore unknown types | trust-anchor-ids-08 §7 | 1a, 3b | `bundle_*`, `properties_*` |
| Optional alternate must not fail or block the order | MTC-09 §9.1 | 3d | `landmark_*_exit_zero` |
| Retry 202 according to `Retry-After` | MTC-09 §9.1 | 3d | `landmark_not_before_respected` |
| Deploy the standalone certificate beside the landmark one | MTC-09 §6.4 | 3c | `issue_records_landmark_*` |
| Serial numbers up to 2^64-1 | MTC-09 §6.2 | 3f | `mtc_fixture_max_serial` |
| Select private-key form by tag | RFC 9881 §6 | 2a | `pkcs8_*` |
| AKP key and thumbprint | RFC 9964 §6 | 4 | `rfc9964_thumbprint` |
| Default ECDSA key P-384 | Let's Encrypt, December 2026 | 5 | `default_cert_key_is_p384` |

## 5. Open items

| Item | How to settle it |
|---|---|
| Real Let's Encrypt MTC profile names and key policy | Check the staging directory. `mtc` and `mtcshortlived` are test names, and `config-next` may differ from production |
| MIPS binary at runtime | Run a phase 0 build on a device or in emulation |
| Renewal hints for MTCs | Watch for an ARI update; 3e is a stopgap |
| `ml-dsa` audit status | Recheck before release |
| MIPS binary size | Compare before and after phase 2 |

## Appendix: MTC fixtures

Landmark certificate made with Boulder's own code (log 5, index 3, `example.com`, P-256 key, expired 2026-01-08):
```
-----BEGIN CERTIFICATE-----
MIIBdzCB8qADAgECAgcFAAAAAAADMAoGCCsGAQUFBwZDMBUxEzARBggrBgEFBQcZ
Aw0Fgt8TBAEwHhcNMjYwMTAxMDAwMDAwWhcNMjYwMTA4MDAwMDAwWjAAMFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEZeryx4iVzP+tku/aQiVMG8J8eGSiD0MzPDRj
k2DgupF680agDwcrK4Fz5Zro+4YTxFdJSGjtiLbxDBS5cdneQ6NCMEAwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBkGA1UdEQEB/wQPMA2CC2V4
YW1wbGUuY29tMAoGCCsGAQUFBwZDA3QAAAAAAAAAAAAAAAAAAAYAYAcAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
-----END CERTIFICATE-----
```
To make a standalone one, add this file as `trees/mtx509/zz_fixture_test.go` in a Boulder checkout at `99f7d7c` (Go 1.27) and run `OUT=<dir> go test ./trees/mtx509/ -run TestZZFixture`. [ran] For the largest serial, also set `in.serial = 0xFFFFFFFFFFFFFFFF`.
```go
package mtx509

import (
	"encoding/pem"
	"os"
	"testing"
)

func TestZZFixture(t *testing.T) {
	in := newBasicInputs(t, newMTCA(t))
	der := mkStandalone(t, in)
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(os.Getenv("OUT")+"/standalone.pem", out, 0o644); err != nil {
		t.Fatal(err)
	}
}
```
