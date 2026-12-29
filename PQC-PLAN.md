# Post-quantum support: implementation plan

For the implementing agent. Revision 7, 2026-12-29. Revision 6 passed adversarial review; revision 7 adds the universal guidelines, the guideline check and the path guard to section 0, and was not reviewed again. Baseline commit `0d6cf54`, version 2.5.4. The [ran] results used the same dependency versions as that `Cargo.lock`, which was compared.
This replaces earlier revisions and merges the Deepseek readiness note after checking it (section 1a). Ignore older advice to use rcgen's `aws_lc_rs` feature.

**Evidence labels.** [ran] = executed in a throwaway copy. [source] = read in code or a spec. [open] = not established; the plan says how to settle it. Anything labelled [ran] was a prototype: write production code from this plan, with the repo's strict lints.

## 0. Working rules

- Read `AGENTS.md` first, then the universal Rust guidelines that `RUST_GUIDELINES.md` points to (https://github.com/andrico21/rust-guidelines): the core and both overlays. They apply to all new code. Where a code sample in this plan differs from them, the guidelines win. One branch and PR per phase. Commit, push and tag only when the user asks.
- Clippy denies `unwrap`, `expect`, `panic`, slice indexing and wildcard enum arms. Print with `outln!`. Pass CA-supplied text through `sanitize`. Annotate each async fn `// cancel-safe:` or `// NOT cancel-safe:` as existing code does.
- The guidelines' lint profile is stricter than the one in `Cargo.toml`, and older code does not meet it. Do not fix older code in these phases, and do not change the lint tables. Every PR must pass the guideline check below. Use `#[expect(lint, reason = "...")]` on the narrowest item, never `#[allow]`.
- Apply [`PQC-PHASE-0.md`](PQC-PHASE-0.md) and [`PATH-GUARD.md`](PATH-GUARD.md) before phase 1. From then on, every path the client writes to goes through `path_guard`, including the new files of phase 3.
- Write the failing test first for every item marked **regression**.
- Never print or log private keys or seeds.
- Before phase 3, recheck the MTC draft revision, Boulder PR #9215 (properties and landmark certificates; #9126 was closed as its duplicate) and the Let's Encrypt staging announcement (community.letsencrypt.org/t/254759).

**Checks for every PR**
```
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo deny check && cargo vet --locked
tests/lint-output-safety.sh && python3 tests/lint-docs.py
bash tests/test-podman.sh
bash .git/guide-check.sh "$(git merge-base origin/master HEAD)"   # from phase 1 on
```
Also update README.md, README.RUS.md, README-IMAGE.md, PARAMETER-FLOW.md, TESTING.md, `acme-client-rs.toml.example` and CHANGELOG.md where behaviour changes. New integration tests start at TC-89; TC-103 belongs to the path guard.

**Guideline check.** It counts violations of the guidelines' lint profile before and after your commits. It fails if the total grows, or if a new file has any. Create it once per clone; it lives in `.git/`, so it is never committed. A run takes about a minute. [ran]
```sh
cat > .git/guide-check.sh <<'SCRIPT'
# usage: guide-check.sh <base commit>   Compares the committed code with <base>.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git diff --quiet HEAD -- src tests Cargo.toml Cargo.lock || { echo 'commit your changes first'; exit 1; }
rules=.git/rust-guidelines
[ -d $rules ] || git clone -q https://github.com/andrico21/rust-guidelines $rules
out=$PWD/target/guide; mkdir -p "$out"
for side in base head; do
  if [ $side = base ]; then rev=$1; else rev=HEAD; fi
  rm -rf "${out:?}/$side"; mkdir "$out/$side"
  git archive "$rev" | tar -x -C "$out/$side"
  python3 - "$out/$side" "$rules/RUST_GUIDELINES.md" <<'PY'
import re, sys
crate, rules = sys.argv[1], open(sys.argv[2]).read()
block = lambda start: rules[rules.index(start):].split("```")[0]
manifest = open(crate + "/Cargo.toml").read()
manifest = re.sub(r"(?ms)^\[lints\..*?(?=^\[(?!lints)|\Z)", "", manifest)
profile = block("[workspace.lints.rust]").replace("workspace.lints", "lints")
open(crate + "/Cargo.toml", "w").write(manifest + "\n" + profile)
# Off until the lint migration: the exceptions it needs would fail the normal clippy run.
settings = block("avoid-breaking-exported-api").replace("check-private-items = true", "check-private-items = false")
open(crate + "/clippy.toml", "w").write(settings)
PY
  (cd "$out/$side" && CARGO_TARGET_DIR="$out/build" cargo clippy --locked --all-targets \
    --message-format=json >"$out/$side.json" 2>"$out/$side.log") || true
done
python3 - "$out" <<'PY'
import collections, json, os, sys
out = sys.argv[1]
def load(side):
    found = {}
    lines = [json.loads(l) for l in open(f"{out}/{side}.json")]
    if not any(m["reason"] in ("compiler-message", "build-finished") for m in lines):
        sys.exit(f"cargo did not run, see {out}/{side}.log")
    for m in lines:
        if m["reason"] != "compiler-message" or "acme-client-rs" not in m["package_id"]: continue
        msg = m["message"]; code = (msg.get("code") or {}).get("code")
        spot = next((s for s in msg["spans"] if s["is_primary"]), None)
        if not code or not spot: continue
        if code[0] == "E" and code[1:].isdigit(): sys.exit(f"{side} does not compile: {msg['message']}")
        path = spot["file_name"]
        if path.startswith("/"): path = os.path.basename(path)  # a lint about the whole crate
        found[code, path, spot["line_start"], spot["column_start"]] = msg["message"]
    return found
base, head = load("base"), load("head")
if not base: sys.exit("no lints reported for the base: the check itself is broken")
count = lambda found: collections.Counter(k[0] for k in found)
more = count(head) - count(base)
new = [k for k in head if not os.path.exists(f"{out}/base/{k[1]}")]
print(f"guideline violations: {len(base)} before, {len(head)} now; {len(new)} in new files")
for lint, n in more.most_common(): print(f"  +{n} {lint}")
for lint, path, line, _ in sorted(new, key=lambda k: k[1:3]): print(f"  {path}:{line} {lint}")
if len(head) > len(base) or new: sys.exit("GUIDELINE CHECK FAILED")
print("GUIDELINE CHECK PASSED")
PY
SCRIPT
```
It leaves out one setting of the profile, `check-private-items`: the exceptions that setting needs would fail the normal clippy run. Remove the check when the lint migration is done. Phase 0 and the path guard are exempt: they add violations that the migration removes.

## 1. Decisions

Made by the user:

| # | Decision |
|---|---|
| D1 | Default certificate key becomes `ec-p384` |
| D2 | Landmark certificates are fetched automatically |
| D3 | The certificate hook runs again when a landmark certificate arrives |
| D4 | Use RustCrypto `ml-dsa` for keys and `x509-cert` for ML-DSA CSRs, on every platform. The user chose this over rcgen's `aws_lc_rs` backend, which needs no new packages [ran] but is excluded from the MIPS releases |
| D9 | Keep an off switch for landmark fetching (`--landmark off`) |
| D10 | Keep `--require-pq-tls` as an opt-in |
| D11 | `cargo vet` exemptions are allowed for exactly the 12 packages in section 3, at the locked versions |

Made in this plan, with reasons:

| # | Decision | Reason |
|---|---|---|
| D5 | ML-DSA certificate keys come **before** MTC | Boulder checks MTC orders against a separate key policy; its `config-next` allows only ML-DSA-44 [source] |
| D6 | An unadvertised profile stays a warning | The draft says SHOULD NOT, and allows privately agreed profiles and mass-revocation replacements. A hard stop could block renewals |
| D7 | No "wait for landmark" mode | Optional in the draft, and it conflicts with not delaying deployment |
| D8 | ML-DSA is opt-in | I found no independent audit of `ml-dsa` [open] |
| D12 | Certificates without an Authority Key Identifier, other than self-signed ones, renew at one quarter of their lifetime remaining, even if `--days` is larger | A 6-day MTC with the README's `--ari --days 30` would otherwise be reissued on every run and never get its landmark certificate (3e) |
| D13 | After renewal, the old MTC is not kept | MTC-09 §10.4 says SHOULD keep both until the old one expires. That needs a certificate set, which one `--cert-output` cannot hold |
| D14 | The properties file is saved as received, not decoded | Nothing in the client uses its values. The TLS server that reads it must parse it |
| D15 | `download-cert` does not ask for properties | It writes the response as is, so its output stays loadable. This departs from a SHOULD in MTC-09 §9.2 for one command |

**Not in scope:** draft-vicente (declared patents), draft-giron (expired), composite or hybrid certificate keys, SLH-DSA (rcgen, Pebble and Boulder's key policy do not offer it [source]), ML-KEM certificate keys, verifying MTC proofs, web server configuration.

## 1a. Where the code stands today

The Deepseek note and this review agree on the current state. Each row was rechecked against `0d6cf54`.

| Area | State | Correction to the Deepseek note |
|---|---|---|
| Certificate keys | `ec-p256`, `ec-p384`, `ed25519` only; `ec-p256` gives P-384 in 2.5.4 (0d) | None |
| `--reuse-key` | Whatever rcgen can load, including RSA, but not ML-DSA. Phase 2 must keep that | It does not mention RSA |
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
| 0 | Fixes for five existing bugs, P-384 default | none |
| 1 | PEM parsing by label, profile warnings | none |
| 2 | ML-DSA core and certificate keys | 0 |
| 3 | MTC download, properties, landmark certificates, renewal | 1, 2 |
| 4 | ML-DSA account keys | 2 |
| 5 | Post-quantum-only TLS option | 0 |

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
- In `build_http_client` (`src/client/http_transport.rs`, the only `reqwest::Client::builder()` in `src/`), first call `install_default()` on the aws-lc provider if `tls-aws-lc` is on, else on ring. Ignore its error: it means a provider is already installed. No new module. With neither feature, use `compile_error!`.
- With both features on (`--all-features` in CI), aws-lc wins. This compiles. [ran]
- `release-mips.yaml`: delete the Python patch step, build with `--no-default-features --features tls-ring`, keep the pinned nightly, and update the header comment. The `tag` input can check out tags that have no `tls-ring` feature: add a step that fails with "tag predates tls-ring; MIPS rebuild not supported". Rebuilding them with the old patch would only produce binaries with this panic.

| Test | Kind | Pass condition |
|---|---|---|
| Both MIPS builds | manual, once the branch is pushed with the user's approval | `gh workflow run release-mips.yaml --ref <branch>` passes. Repeat in phase 2. A run without a tag publishes nothing |
| Whole unit suite with `--no-default-features --features tls-ring` | new CI job | Passes (prototype: 250 passed [ran]) |
| Pebble suite with that binary, `ACME_TEST_RING=1` | same CI job | Issues a certificate. **Regression** |
| `aws-lc` absent from the ring dependency tree | same CI job | `cargo tree --no-default-features --features tls-ring -i aws-lc-rs` fails with "did not match any packages" (exit 101) [ran] |

### 0b. Renewal without `--force` orders a certificate, then discards it

`persist_private_key` refuses to overwrite the key unless `--force` is set, and runs after issuance. The README cron example has no `--force`. Reproduced: the CA issued a second certificate, the client exited with an error, and the old certificate stayed. [ran] Repeated runs would use up rate limits. The comment in `preflight::run` shows overwriting on renewal was intended.

**Change:** in `run`, allow the overwrite when `cert_output` already existed at the start and the decision is `Renew` or `Reissue`. Record this in `RunContext` (for example `replacing_existing: bool`). Fresh issuance and `finalize` keep the refusal.

More changes, so that a failed write neither breaks the pair on disk nor wastes a certificate on every run:
- Before `newOrder`, when this run will write a key: refuse a symlinked key path (`write_secret_file` does, but only after issuance); refuse a path that resolves to the account key (`paths_resolve_same`); and create and remove a temporary file in the key's directory. A key that is itself a bind-mounted file cannot be replaced by rename; document it as unsupported without `--reuse-key`.
- Before `newOrder`, check that `--cert-output` can be written: open an existing file for writing without truncating it; for a new file, create and remove a temporary file in its directory. For both outputs, create a missing parent directory first, as `write_secret_file` does today.
- Keep today's write order: key, then `cert.pem` in place. A crash between them leaves the old, still due certificate, so the next run repairs the pair. The reverse order would leave a fresh certificate that later runs skip. Before writing, keep the old key (in `Zeroizing`) and old certificate in memory. If the certificate write fails and there was an old pair, write both back. If there was none, keep the new key and print the full recovery command: `download-cert` with the certificate URL, `--directory`, `--account-key`, `--account-url`, and `--output` set to the `--cert-output` path. Return the error either way.
- **Recover from `alreadyReplaced`.** With `--ari`, the order names the old certificate in `replaces`. Once the CA has issued or is processing a replacement, it answers later orders with HTTP 409 `alreadyReplaced` (RFC 9773 §5; Boulder does this [source]). The client does not handle it, so after a lost certificate every `--ari` run fails until the old one expires, also after upgrading to this fix. In `order_step::place`, if `new_order_replacing` fails with that error type, warn and order **once** more without `replaces`. Return any other error as today. Detect the type in `src/client/acme.rs` before `ensure_success`, which flattens it to text; `lookup_account` shows the pattern. Add an `AlreadyReplaced` variant to `AcmeErrorType`. The retry loses the ARI rate-limit exemption.

The README's `--force` row and the comment in `preflight::run` must describe the new overwrite rule. Do not require the existing key to match the old certificate: after a crash it does not, and the next run must still repair the pair.

Extend `test_support.rs` here so a `Route` can return a sequence of responses.

| Test | Kind | Pass condition |
|---|---|---|
| `renewal_overwrites_existing_key_without_force` | mock | Key file replaced; certificate file equals the served one. **Regression** (the mock cannot sign the client's random key, so TC-89 checks the match) |
| `symlinked_key_refused_before_order` | mock | Error; no `newOrder` |
| `unwritable_cert_output_refused_before_order` | mock | `--cert-output` is a directory: error, no `newOrder` |
| `failed_cert_write_restores_old_pair` | unit | Write step called with a failing writer: old key and certificate back on disk |
| `fresh_issue_failed_cert_write_keeps_key` | unit | New key kept; error contains the recovery command |
| `already_replaced_retries_without_replaces` | mock | 409, then a second `newOrder` without `replaces` issues; a second 409 or another error is returned. **Regression** |
| `unwritable_key_dir_refused_before_order` | mock | Parent of `--key-output` is a file: error, no `newOrder` |
| `missing_output_dir_is_created` | mock | Both outputs in a new directory: issues, as today |
| `account_key_as_key_output_refused` | mock | Error, no `newOrder`; account key unchanged |
| `fresh_issue_still_refuses_existing_key` | mock | Error before any `newOrder` |
| TC-89 | Pebble | Issue, then `--days 9999` without `--force`: serial changes, key matches certificate |

### 0c. An IP address in the common name

`build_csr_with_keypair` copies the first name into the CN. Boulder rejects any CSR with an IP address there. [source]

**Change:** one shared helper `csr_common_name(domains) -> Option<&str>`: the first DNS name of at most 64 bytes, otherwise no CN. Use it for rcgen and, in phase 2, ML-DSA. The CN otherwise keeps today's value.

| Test | Kind | Pass condition |
|---|---|---|
| `csr_ip_only_has_empty_subject` | unit | No CN; IP in SAN. **Regression** |
| `csr_ip_then_dns_uses_dns_cn` | unit | CN is the DNS name |
| `csr_long_first_name_skipped` | unit | No CN over 64 bytes |
| TC-90 | Pebble | IP-only order issues (empty subject accepted for an ML-DSA CSR [ran]) |

### 0d. `ec-p256` produces P-384 keys in 2.5.4

`generate_csr` maps `EcP256` to `rcgen::KeyPair::generate()`. rcgen 0.14.12 changed that default to P-384; 0.14.10, used by 2.5.3, gave P-256. [ran] So in 2.5.4 both the documented default and an explicit `ec-p256` give P-384. This is a one-line fix. Release it together with 0f: on its own it would move default users from P-384 back to P-256, and 0f would move them again.

**Change:** `EcP256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)`. Never use `generate()`. Name 2.5.4 as affected in the changelog.

| Test | Kind | Pass condition |
|---|---|---|
| `cert_key_curve_matches_option` | unit | The CSR's public key is P-256, P-384 or Ed25519 as requested. **Regression** |

### 0e. A directory without `revokeCert` is refused

`Directory.revoke_cert` is a required field, so the client fails with "missing field `revokeCert`" on the public MTC test server used in 3f. [ran]

**Change:** make it `Option<Url>`. Only `revoke-cert` needs it, and reports clearly when it is missing.

| Test | Kind | Pass condition |
|---|---|---|
| `directory_without_revoke_cert` | mock | `run` works; `revoke-cert` gives a clear error. **Regression** |

### 0f. P-384 default (D1)

A separate small PR. Change `defaults::run::CERT_KEY_ALGORITHM`; the CLI and config display both read it. Then fix the tests and documents that name `ec-p256` as the default. Record it in the changelog as a behaviour change: some old devices support only P-256. For 2.5.4 users the key type does not change, because of 0d.

| Test | Kind | Pass condition |
|---|---|---|
| `default_cert_key_is_p384` | unit | CLI and config display agree |
| `explicit_p256_still_works` | unit | P-256 CSR (needs 0d) |

---

## Phase 1: PEM parsing and profile warnings

### 1a. Read certificates by label

`pem::parse` takes the first block whatever its label. With `CERTIFICATE PROPERTIES` first, an 89-day certificate was not recognised and the client ordered another. [ran]

New `src/cert_pem.rs`. Add `leaf_der` now. Add `split_properties` and its tests in phase 3, where it gets its first caller; otherwise clippy fails on dead code:
```rust
/// DER of the first CERTIFICATE block; error if there is none.
pub(crate) fn leaf_der(pem: &str) -> Result<Vec<u8>>;
/// (properties block, rest), as slices of the input, never re-encoded.
pub(crate) fn split_properties(pem: &str) -> Result<(Option<&str>, &str)>;
```
For `split_properties`, properties are valid only as the first block and once. Ignore other labels. Keep the order.

Use `leaf_der` in `cert_days_remaining`, `cert_san_identifiers`, `cmd_revoke`, `cmd_renewal_info` and `load_ari_certificate_and_client`, then remove `pem_to_der`. It ignores all other blocks. Leave private-key parsing alone.

### 1b. Profiles

- No new error type: an unknown error URN such as `invalidProfile` is already shown with the server's detail.
- Extend the existing warning in `order_step::place` and `cmd_order` to cover a server that advertises no profiles (D6). Move the duplicated check into one helper.
- Warn if a profile was requested and the returned `order.profile` is different or absent. Today it is printed only in text mode, and the JSON reports the requested name.
- Change draft references from -01 to -03. Descriptions may now be URLs, including `data:` URLs: print them sanitised, never fetch them.

| Test | Kind | Pass condition |
|---|---|---|
| `leaf_with_properties_first` | unit | Leaf is the first CERTIFICATE |
| `leaf_der_needs_certificate` | unit | Error without a CERTIFICATE block |
| `leaf_der_never_panics` | proptest | Ok or Err |
| `renewal_skips_with_properties_first` | mock | No `newOrder`. **Regression** |
| `ari_and_revoke_use_leaf_with_properties` | mock | Correct certID and payload |
| `invalid_profile_at_{new_order,finalize}_shown` | mock | URN and detail in the error |
| `unadvertised_profile_warns_and_continues` | mock | One `newOrder` sent |
| `profile_mismatch_warns` | mock | Order continues |
| TC-91, TC-92 | Pebble | `shortlived` issues; `nope` warns, then shows the server's `invalidProfile` error |

---

## Phase 2: ML-DSA core and certificate keys

**Dependencies:** `ml-dsa = { version = "0.1.3", features = ["zeroize"] }`, `x509-cert = { version = "0.3.2", features = ["builder"] }`, and direct `signature` 3 and `spki` 0.8 if needed. Do not go below `ml-dsa` 0.1.0: pre-releases have advisories, including RUSTSEC-2025-0144. Both crates pass `cargo check` for mips and mipsel musl. [ran]

### 2a. `src/mldsa.rs`, the only module that uses `ml_dsa`

- Generate from a 32-byte `getrandom` seed held in `Zeroizing`. Key types are `ZeroizeOnDrop`. [ran]
- Sign with `expanded_key().sign_randomized(msg, b"", &mut getrandom::SysRng)`. [ran] Use deterministic signing only for test vectors. Only `ExpandedSigningKey` implements `RandomizedSigner`. CSRs sign through the builder, so add a separate signing function only in phase 4, where account keys use it.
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
- Build the CSR with `x509_cert::request::RequestBuilder` (the same name in `x509_cert::builder` is deprecated, which fails clippy) and a `SubjectAltName` extension. Finish with `build_with_rng(sk.expanded_key(), &mut rand_core::UnwrapErr(getrandom::SysRng))`; plain `build` signs deterministically. [ran] It matched rcgen's subject and SANs for DNS, punycode and IPv6 names. [ran]
- `encrypt_private_key` works unchanged on ML-DSA PKCS#8. [ran]
- On `badCSR` or `badPublicKey` with an ML-DSA key and no profile, add a hint: public CAs do not accept ML-DSA for ordinary certificates. No hint for other cases: the client cannot tell which profiles are for MTCs. Never change the key type automatically.

| Test | Kind | Pass condition |
|---|---|---|
| `rfc9964_mldsa44_vector` | unit | Deterministic signature and public key match appendix A.1 [ran] |
| `pkcs8_seed_and_both_load_same_key` | unit | Same public key |
| `pkcs8_refuses_{expanded_only,params,short_seed,trailing}` | unit | Specific error without key bytes |
| `pkcs8_never_panics` | proptest | Ok or Err |
| `csr_mldsa_{44,65,87}_verifies` | unit | Signature valid; parameters absent |
| `csr_mldsa_names_match_rcgen` | unit | DNS, wildcard, IPv4, IPv6 |
| `classic_csr_unchanged` | unit | Same subject, SANs and algorithm |
| `reuse_key_{classic,mldsa}_keeps_public_key` | unit | Same key after reload |
| `encrypted_mldsa_roundtrip` | unit | Same seed |
| `cert_key_algorithm_names` | unit | All six parse from CLI and config; the error lists all |
| `bad_csr_hint_mldsa_no_profile` | mock | Hint shown; absent when a profile is set |
| `csr_mldsa_signature_is_randomized` | unit | Two CSRs from one key differ [ran] |
| TC-93 to TC-95 | Pebble | Each size issues; key matches certificate [ran] |
| TC-96 | Pebble | `--reuse-key` with an OpenSSL default key |
| TC-97 | Rust test, OpenSSL 3.5+ | Writes each CSR to a temporary file; `openssl req -inform DER -verify -noout` exits 0 [ran]. No new CLI option |

---

## Phase 3: Merkle Tree Certificates

### 3a. Download

- `signed_request_inner` takes an optional `Accept`. On every certificate download in `run`, and on every landmark fetch, send:
  `application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.9`
  `download-cert` never sends it (D15). Handle either response type. Boulder and Pebble currently ignore the header [source], so also accept a plain chain.
- `download_certificate` also returns the first valid optional alternate, `Option<Url>`. The draft allows several, but §9.2 describes one landmark URL per certificate.
- Read every `Link` header value. Match `rel` case-insensitively as a space-separated list containing `acme-optional-alternate`. Resolve relative URLs against the certificate URL. Validate with `validate_acme_url`. Skip a bad link with a warning.

### 3b. Properties

Split the response with `split_properties` and save the full response as received. Do not decode the list (D14). `--print-cert` prints what `cert.pem` contains. If the split fails because a properties block is late or repeated, warn and save only the CERTIFICATE blocks, re-encoded from `pem::parse_many`.

### 3c. Files

For `--cert-output cert.pem`:

| File | Content |
|---|---|
| `cert.pem` | Standalone chain without properties, the format servers expect today |
| `cert.properties.pem` | The full standard file: properties, then chain. Only if sent |
| `cert.landmark.pem` | The landmark response as received |
| `cert.landmark.json` | Pending state: `url`, `leaf_sha256`, `not_before` |

Names: remove a final `.pem` from the `--cert-output` file name, then append the suffix. Without a final `.pem`, append to the whole name, so `example.com` gives `example.com.landmark.pem`.

Write the three `.pem` files with `std::fs::write`, as `cert.pem` is today. That keeps the existing mode, owner, symlinks and bind mounts; a rename onto a bind-mounted file fails with `EBUSY` [ran], and the repo's temp-file helper creates files as 0600. Write `cert.landmark.json` with the existing `write_secret_file`.

Order on issuance: key and `cert.pem` as in 0b, `cert.properties.pem`, delete old landmark files, write the new pending state, report, hook. If there are no new properties, delete the old properties file.

If the certificate being replaced has an Authority Key Identifier and the new one has none, warn that an MTC is replacing a classical certificate (3g).

Once the key and `cert.pem` are saved, a failure to write or delete any other file only warns. The report and the hook always run; otherwise the server would keep its old certificate, because later runs skip.

### 3d. Landmark certificates

A landmark certificate normally is not ready at issuance (the server answers 202), so the issuing run only records the URL, with `not_before` set to now. It makes no extra request and nothing is delayed.

Later `run` calls:
1. Before `renewal::check`, if `cert.landmark.json` exists and `not_before` has passed, try once, within 30 seconds overall. Pass the limit as a parameter so tests can shorten it.
2. Build the client with `build_client`. Without `--account-url`, call `lookup_account`, which never registers an account.
3. Send a POST-as-GET with the `Accept` value above.
4. Handle the result:

   | Result | Action |
   |---|---|
   | 200, checks pass | Save `cert.landmark.pem` |
   | 200, checks fail | Warn and delete the state, so it is not fetched again on every run |
   | 202 | Set `not_before` from `Retry-After`, default 1 hour, cap 23 hours, so a daily job does not miss a day by seconds |
   | 404, 410 | Warn and delete the state |
   | Other error or timeout | Warn and keep the state |

5. Run `renewal::check`. On `Skip`, if a landmark certificate was just saved, run the hook with `ACME_EVENT=landmark`. Delete the state after the hook succeeds, or after saving if no hook is configured. If the hook fails, warn, keep the state so the next run retries, and exit 0. On `Renew` or `Reissue`, skip that hook call.

Checks before saving: the state's `leaf_sha256` matches `cert.pem`; and the public key, serial number and SANs equal those of `cert.pem`. The serial matches because both certificates describe the same log entry. If `leaf_sha256` does not match, delete the state.

A landmark problem never changes the exit code.

**Options:** `--landmark <auto|off>`, config `landmark`, default `auto` (D2, D9). `off` records no state and makes no landmark request. Show the key in `show-config`, whose list in `src/handlers/config.rs` is written by hand. No separate command.

**Hook variables:** `ACME_EVENT` (`issued` or `landmark`), `ACME_CERT_PROPERTIES_PATH`, `ACME_LANDMARK_CERT_PATH`; the last two only when the file exists. For the `landmark` event, `ACME_KEY_ENCRYPTED` comes from the key file's PEM label and `ACME_DOMAINS` from the certificate's SANs. For `issued`, existing variables are unchanged.

**JSON:** unchanged, apart from the new skip reason in 3e. Do not remove the `reissue` object that precedes `issued`; TC-77 checks for both.

### 3e. Renewal

MTCs have no Authority Key Identifier, so `compute_cert_id` fails [ran] and ARI cannot be used. Two cases then renew on **every** run: `--ari` without `--days`, and any `--days` at or near the lifetime. `mtcshortlived` certificates last 6 days, and the README recommends a daily `--ari --days 30`. That would reach Let's Encrypt's limit for identical certificates, and step 5 above would never run the landmark hook. [source]

**Change:** only when the certificate has no Authority Key Identifier, is not self-signed (issuer differs from subject), **and** `--ari` or `--days` is set:
- Threshold = the smaller of `--days` and one quarter of the certificate's total lifetime. Without `--days`, one quarter. This is the 75% point that MTC-09 §10.4 recommends.
- Compare durations, not whole days: `cert_days_remaining` rounds down.
- The skip and renew messages show the threshold used. No separate warning, which would repeat on every run; document the rule.
- Skip output: text "Certificate {path} has {n} hours remaining (threshold: {m} hours, no Authority Key Identifier), skipping renewal"; JSON `action: skip`, `reason: lifetime`, `hours_remaining`, `threshold_hours`, `cert_path`.

Unchanged: plain `run` with neither flag always renews, which is also how to force renewal of such a certificate; and certificates with the identifier, and self-signed ones such as placeholders, follow today's rules, including `--days 9999`.

### 3f. Tests

Extend `test_support.rs`: `CapturedRequest` records headers; a `Route` can delay its reply. Landmark tests write `cert.pem`, its landmark twin and the state file from one test key before the run.

Existing `--days` tests use self-signed certificates and must pass unchanged. `no_aki_*` fixtures must be signed by a separate test issuer, without the identifier. Give issuer and leaf different distinguished names, because rcgen's default is the same for both and 3e would treat them as self-signed. Also set `not_before`, because rcgen's default is 1975.

Fixture: see the appendix. Embed it as a string constant, because `.gitignore` excludes `*.pem`. x509-parser reads its expiry and SANs. [ran] It expired on 2026-01-08, so tests needing a valid certificate should prepend a property block to an rcgen certificate.

| Test | Kind | Pass condition |
|---|---|---|
| `link_header_forms` | unit | Several values, quoting, several `rel`s, relative URLs, first valid link wins |
| `link_invalid_skipped` | mock | `http://10.0.0.5/` link: warning; certificate saved |
| `link_private_address_rejected` | unit | `https://10.0.0.5/` with `RequireHttps` and `PublicOnly` is skipped (the mock's `--insecure` allows private addresses) |
| `accept_header_sent_by_run_only` | mock | `run`: exact value; `download-cert`: absent |
| `plain_response_accepted` | mock | Works as today |
| `split_is_byte_identical` | unit | The two parts joined equal the input; a plain chain comes back whole |
| `split_rejects_{two_property_blocks,late_properties}` | unit | Error |
| `split_never_panics` | proptest | Ok or Err |
| `sibling_write_failure_still_runs_hook` | mock | `cert.properties.pem` is a directory: warning, exit 0, hook runs once |
| `properties_saved_as_received` | mock | `cert.properties.pem` equals the response; `cert.pem` has no properties |
| `misplaced_properties_still_saves_chain` | mock | `cert.pem` saved, warning |
| `cert_write_keeps_mode_and_symlink` | mock | 0644 file and symlinked path unchanged after renewal |
| `sibling_names` | unit | `cert.pem`, `example.com`, `a.crt` give distinct names |
| `issue_records_landmark_without_request` | mock | State written; URL not requested |
| `landmark_202_then_200_across_runs` | mock | Saved on the second try; no `newOrder` or new account |
| `landmark_not_before_respected` | mock | No request before that time |
| `landmark_{404,500,timeout}_exit_zero` | mock | State handled as in the table |
| `landmark_mismatch_refused` | mock | Wrong key, serial or SANs: not saved; state deleted |
| `landmark_hook_event_and_retry` | mock | Runs once with `landmark`; if it failed, exit 0 and again next run |
| `landmark_without_hook_clears_state` | mock | Saved; no second request on the next run |
| `renewal_replaces_landmark_files` | mock | Old files deleted only after the new `cert.pem` is saved |
| `landmark_off_ignores_links` | mock | No state file; an existing state file causes no request |
| `mtc_fixture_{expiry,sans}` | unit | Correct values from the appendix certificate |
| `max_serial_is_read` | unit | rcgen certificate with serial `u64::MAX` |
| `no_aki_short_cert_skips` | mock | Fresh 6-day certificate without the identifier, for each of `--ari`, `--days 5`, `--ari --days 30`: no `newOrder`; with a landmark ready, one `landmark` hook call. **Regression** |
| `no_aki_renews_below_quarter` | mock | `newOrder` sent |
| `no_aki_plain_run_renews` | mock | `newOrder` sent |
| `aki_days_unchanged` | mock | `--days 9999` still renews |
| `self_signed_days_unchanged` | mock | A 30-day self-signed certificate with `--days 30` renews at once |
| `skip_lifetime_json` | mock | Fields as in 3e |
| TC-98 | Let's Encrypt staging, manual | See below |

**TC-98** needs a public test domain. Run twice; the first run issues, the second prints the `lifetime` skip:
```
acme-client-rs --directory https://acme-staging-v02.api.letsencrypt.org/directory \
  --account-key acct.key run --generate-account-key-if-missing --contact <email> --profile mtcshortlived \
  --cert-key-algorithm ml-dsa-44 --ari --days 30 \
  --challenge-type http-01 --challenge-dir <webroot> \
  --cert-output mtc.pem --key-output mtc.key <domain>
```

**TC-98b, landmark certificates, manual.** Geomys runs a public ACME server for testing MTC clients, `https://acme.insecure.exp.magnolia-ca.dev/directory`. Its announcement says it does no domain validation and issues landmark-relative certificates (groups.google.com/a/chromium.org/g/mtcs, "The Geomys MTC test instances"). [source] It has no profiles and no `revokeCert` (0e). [ran] Run as in TC-98 with a throwaway account and domain, without `--profile` and `--contact`, and with `--on-cert-issued`. Then run again until `mtc.landmark.pem` appears. Pass: one `landmark` hook call and the checks in 3d succeed. Which key types it accepts, and its lifetime and landmark interval, are [open]. If its behaviour differs from 3a or 3d, stop and recheck the draft before changing the code.

**Limits of testing.** Pebble has no MTC support. Let's Encrypt staging issues MTCs but does not yet offer properties, landmark certificates, ARI or revocation for them. [source] Those paths are tested against our mock server and, by hand, the Geomys server. Say so in the README and mark the feature experimental.

### 3g. What the documentation must say

Staging users report the following (community.letsencrypt.org/t/254760, posts 7, 11, 13, 20):
- nginx 1.28.3, Apache 2.4.66 and HAProxy 3.2.25 refuse to start with an MTC at default settings (`ca md too weak`; seen with OpenSSL 3.5.5). The reported workaround lowers the OpenSSL security level. Do not recommend it.
- With only an MTC installed, HTTP-01 renewal fails if HTTP redirects to HTTPS. It works when a classical certificate is installed too.

So document MTC as a **second** `run` with its own `--cert-output` and `--key-output`, beside a classical certificate, never as a flag added to an existing job. Give the full command, including `--cert-key-algorithm ml-dsa-44`, because the P-384 default is refused. Recommend running it at least twice a day: a quarter of 6 days leaves about 36 hours for retries. Recheck both reports before release.

Also document that `cert.landmark.pem` is deleted at each renewal and returns on a later run. Servers must not name it in a fixed configuration; use it from the hook, when `ACME_LANDMARK_CERT_PATH` is set.

---

## Phase 4: ML-DSA account keys

- `src/jws.rs`: `KeyAlgorithm::MlDsa44` (`ml-dsa-44`) and a boxed `KeyInner` variant. Add it to the `assert_zeroize_on_drop` block. Only ML-DSA-44: it is the only size Boulder accepts for accounts.
- Choose ML-DSA by OID before the existing try-each-type loading, in both the DER and PEM paths.
- JWK: `{"kty":"AKP","alg":"ML-DSA-44","pub":"<base64url>"}`. Thumbprint JSON order: `alg`, `kty`, `pub`.
- `badSignatureAlgorithm` needs no change: its type and detail are already shown. Do not retry or change keys.
- The default stays ES256. `generate-key`, `key-rollover` and `--account-key-algorithm` need no new options. Add the name to the fixed list in the `cli_config.rs` error and the comment in `config.rs`.

| Test | Kind | Pass condition |
|---|---|---|
| `randomized_signatures_differ_and_verify` | unit | Both verify |
| `account_key_algorithm_names` | unit | `ml-dsa-44` parses from CLI and config; the error lists it |
| `rfc9964_thumbprint` | unit | `T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o` for the all-zero seed [ran] |
| `mldsa_account_key_roundtrip_{plain,encrypted}` | unit | Same thumbprint [ran] |
| `existing_account_keys_still_load` | unit | All six types |
| `new_account_akp_jwk_then_kid` | mock | Correct headers |
| `eab_with_mldsa_outer_key` | unit | EAB payload is the AKP JWK |
| `rollover_{es256_to_mldsa,mldsa_to_es256}` | mock | Both signatures verify |
| Extend TC-20 with `ml-dsa-44` | Pebble | Issues [ran] |
| TC-99, TC-100 | Pebble | Rollover from ES256; revocation [ran] |

---

## Phase 5: post-quantum-only TLS

- **`--require-pq-tls`** (D10), off by default, with config support, including `show-config`. In `main`, before any client exists, install a provider whose `kx_groups` keeps only `X25519MLKEM768`. A classical server is then refused and a hybrid one works. [ran] rustls's `ring` provider has no such group [source], so on ring builds exit with a clear error.
- **`--insecure` with an ML-DSA server certificate fails**, because reqwest's no-verify list omits those schemes; verified connections work. [ran] Document it and recommend trusting a private CA instead.

| Test | Kind | Pass condition |
|---|---|---|
| `require_pq_on_ring_errors` | unit, ring job | Clear error |
| TC-101, TC-102 | OpenSSL `s_server` | X25519: non-zero exit and a handshake error; X25519MLKEM768: exit 0 |

Skip both on ring builds, where the flag must instead give its clear error (the unit test above). The ring CI job sets `ACME_TEST_RING=1`, which `test-podman.sh` passes to `test.sh`.

`s_server` can act as the directory server for `list-profiles`, which makes one GET. Without the new flag, both groups exit 0. [ran]
```
# ./dir holds a full HTTP response: status line, Content-Type, blank line, directory JSON with meta.profiles
openssl s_server -accept 18443 -cert c.pem -key k.pem -groups X25519 -HTTP      # or X25519MLKEM768
acme-client-rs --directory https://localhost:18443/dir --insecure --require-pq-tls list-profiles
```

---

## 3. CI

- **Pebble:** `ghcr.io/letsencrypt/pebble@sha256:b436c398c723ca209129218e907a3c3fdcaeab71bc42e5bdef819645ad94ac37` supports ML-DSA accounts and certificate keys. [ran] Pin it in `test-podman.sh`.
- **Ring job:** see 0a. It stands in for MIPS on every PR.
- **OpenSSL tests** need 3.5 or later. If it is missing, fail in CI and skip locally.
- **`cargo vet`** blocks on 12 new packages: `ml-dsa` 0.1.3, `module-lattice` 0.2.7, `shake` 0.1.0, `keccak` 0.2.4, `sponge-cursor` 0.1.0, `x509-cert` 0.3.2, `der_derive` 0.8.0, `flagset` 0.4.7, `sha1` 0.11.0, `tls_codec` 0.4.2, `tls_codec_derive` 0.4.2, `zeroize_derive` 1.5.0. [ran] The user allows exemptions for exactly these, at the locked versions (D11). Ask again if a name or version changes. `cargo deny` licences, bans and advisories pass. [ran]
- **`mutants.yaml`:** add `cert_pem.rs` and `mldsa.rs`.

## 4. Traceability

| Requirement | Source | Phase | Main test |
|---|---|---|---|
| Show `invalidProfile` at order and finalize | profiles-03 §4 | 1b | `invalid_profile_at_*` |
| Do not normally request unadvertised profiles | profiles-03 §4 | 1b | `unadvertised_profile_*` |
| Send `Accept` for the properties format (not in `download-cert`, D15) | MTC-09 §9.2, trust-anchor-ids-08 §7.4 | 3a | `accept_header_sent_by_run_only` |
| Properties block first and once | trust-anchor-ids-08 §7 | 3b | `split_*`, `properties_saved_as_received` |
| Renew at about 75% of the lifetime | MTC-09 §10.4 | 3e | `no_aki_*` |
| Handle `alreadyReplaced` | RFC 9773 §5 | 0b | `already_replaced_retries_without_replaces` |
| Keep the old certificate until it expires | MTC-09 §10.4 | not done, D13 | none |
| Optional alternate must not fail or block the order | MTC-09 §9.1 | 3d | `landmark_*_exit_zero` |
| Retry 202 according to `Retry-After` | MTC-09 §9.1 | 3d | `landmark_not_before_respected` |
| Deploy the standalone certificate beside the landmark one | MTC-09 §6.4 | 3c | `issue_records_landmark_*` |
| Serial numbers up to 2^64-1 | MTC-09 §6.2 | 3f | `max_serial_is_read` |
| Select private-key form by tag | RFC 9881 §6 | 2a | `pkcs8_*` |
| AKP key and thumbprint | RFC 9964 §6 | 4 | `rfc9964_thumbprint` |
| Default ECDSA key P-384 | Let's Encrypt, December 2026 | 0f | `default_cert_key_is_p384` |

## 5. Open items

| Item | How to settle it |
|---|---|
| Let's Encrypt's production MTC profile name, lifetime and key policy | Check the production directory at launch. Staging offers `mtcshortlived`: 6 days, ML-DSA-44 keys only [source] |
| MIPS binary at runtime | Run a phase 0 build on a device or in emulation |
| Renewal hints for MTCs | Watch for an ARI update; 3e is a stopgap |
| `ml-dsa` audit status | Recheck before release |
| MIPS binary size | Compare before and after phase 2 |

## Appendix: MTC fixture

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
