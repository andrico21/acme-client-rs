# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Tags are bare semver (e.g. `2.2.2`, no `v` prefix). Releases prior to 2.2.0
are documented only in git history and GitHub releases.

## [Unreleased]

### Changed

- Dependency bumps: `nix` 0.31.4 → 0.32.0 (its breaking changes are in APIs
  that this client does not use), `reqwest` 0.13.5 → 0.13.6, `hyper-util`
  0.1.22 → 0.1.23 and, behind `reqwest`, `tower-http` 0.6.11 → 0.7.1. The
  `cargo vet` exemptions move with them. Releases younger than the 3-day
  publish-age cooldown of the Rust guidelines are not taken.

## [2.5.5] - 2026-12-30

### Fixed

- **Renewals without `--force` failed after the CA had issued the
  certificate.** `run` ordered a new certificate, refused to replace the
  existing key file and discarded the certificate, so every attempt used up
  rate limit. Affected: 2.0.0 to 2.5.4. Workaround for these versions: add
  `--force`; `--days` still applies.
- **A renewal now replaces the private key, and the new key is ECDSA P-384**
  unless `--cert-key-algorithm` says otherwise. 2.5.4 already created P-384
  keys, even with `--cert-key-algorithm ec-p256`, but its documentation said
  P-256. Some old devices support only P-256: pass `ec-p256` for them. To keep
  the key, use `--reuse-key`.
- **`revoke-cert` could send a private key to the CA.** It sent the first PEM
  block of the file, whatever that was, and could even report success. This
  happened if the file was a private key, or if it held a private key before the
  certificate. Affected: all versions up to 2.5.4. If you ran `revoke-cert` on
  such a file, treat that key as exposed and replace it: get a certificate with
  a new key. The certificate was not revoked either, so revoke it again. The
  command now sends only the first certificate in the file. If there is none, it
  stops before it contacts the CA. No other command could send a key.
- `renewal-info`, and `run` when it checks the renewal window, the expiry date
  and the domains, now also accept a file that holds a private key before the
  certificate. Before, `run` could not read such a file and tried to renew it
  every time.
- **Some account keys were stored without encryption although a password was
  given.** Upgrading does not change a key that is already on disk. Affected
  are account keys created with:
  - `run --generate-account-key-if-missing` and `--account-key-password-file`
    or `ACME_ACCOUNT_KEY_PASSWORD_FILE` (2.2.1 to 2.5.4);
  - `generate-key` with a password file whose first line is blank (2.0.0 to
    2.5.4). `key-rollover` accepted such a file for an unencrypted new key;
  - an empty `--account-key-password` or `ACME_ACCOUNT_KEY_PASSWORD`. This key
    is encrypted, but it opens without a password.

  Look at the first line of the key file. `BEGIN PRIVATE KEY` means that the
  key is not encrypted. `BEGIN ENCRYPTED PRIVATE KEY` proves nothing if the
  password could have been empty. The client now warns when it loads a key that
  the given password does not protect.

  Replace an affected key, because others may have read it. The account stays
  the same. Add the global options that you normally use, such as
  `--directory`:

  ```
  acme-client-rs generate-key --account-key new.key --account-key-password-file password.txt
  acme-client-rs key-rollover --account-key account.key --new-key new.key --new-key-password-file password.txt
  ```

  Then use `new.key` and its password file instead of the old key.
- **A blank key password was accepted.** With a blank first line in
  `--key-password-file`, the certificate key was stored unencrypted. A blank
  password from any source is now an error when a key is created, for account
  keys and certificate keys, before the CA is contacted for an order.
- **`run`, `finalize` and `download-cert` could overwrite the account key**,
  and `run` could overwrite the new private key with the certificate. The
  account key, `--cert-output` and `--key-output` must now be three different
  files, also through symlinks and hard links. `--force` does not change that.
- **A download that was not a certificate replaced a working certificate and
  key.** `run` and `download-cert` now check it first and leave the existing
  files alone if it is not a valid certificate; `run` also checks that it
  belongs to the new key.
- A password file is read only once, so it can be a pipe such as
  `<(pass show acme)`. `run` reads `--key-password-file` before it orders a
  certificate; a wrong path no longer wastes one.
- **A failing DNS cleanup hook was not reported.** The client now warns and
  names the TXT record that may still exist when validation fails or a later
  record cannot be created. After Ctrl-C it does so if the client was waiting
  for DNS or for the CA. It can still miss records if Ctrl-C arrives while an
  `--on-challenge-ready` hook runs or while a failed run is cleaning up, and
  SIGTERM, for example from `docker stop`, starts no cleanup at all.
- When a CA requires External Account Binding, the error no longer recommends
  `--eab-kid` and `--eab-hmac-key` to commands that do not have these options.
  It now explains what works for each command. The README no longer says that
  `run` needs EAB only once.
- `--cert-key-algorithm` in `--help` now marks `ec-p384` as the default
  instead of `ec-p256`.
- **`--reuse-key` pointing at the account key was accepted and used as the
  certificate key.** It is now refused before anything is ordered, as
  RFC 8555 §11.1 requires; reuse a separate key file instead.
- A very large `--challenge-timeout` or `--dns-wait` no longer makes the client
  panic.
- **MIPS binaries crashed on first network use** with "No rustls crypto provider
  is configured". They are now built with the new `tls-ring` Cargo feature.
- With `--ari`, a renewal no longer keeps failing with `alreadyReplaced` after
  an earlier run lost its certificate; it orders once more without `replaces`.
- **An error after the CSR was sent could cost the private key of an issued
  certificate.** If the connection broke, the CA needed more than 10 minutes,
  the download failed or you pressed Ctrl-C, the CA could still issue the
  certificate, but the key was gone. `run` now deletes the new key only if the
  CA clearly refuses the CSR or the order becomes invalid. Otherwise it keeps
  the key, names its file and the order URL, and shows the commands that finish
  the order by hand. If the program is stopped with SIGTERM, for example by
  `docker stop`, or killed, the key stays too, but there is no message. With a
  key password, the file is encrypted from the start.
- **A renewal with `--force` that failed or was killed while it saved its files
  could lose the old private key** and leave a new key next to the old
  certificate. `run` now writes both new files in full before it replaces
  anything. Until the certificate is saved, it keeps the old key next to the new
  one as `.acme-old.` and 16 hex digits.
  - If saving fails, the old certificate and key stay in place or are restored.
    If they cannot be restored, no file is deleted.
  - If saving fails, the new key is kept too, also for a first issuance. The
    error names it and the URL of the certificate, and shows the commands that
    put the new files in place.
  - If `run` was killed, the next run repairs the files and renews without
    `--force`. If it puts the old key back, or if it renews because the
    certificate is empty or cut off, it keeps the key that it replaces as
    `.acme-replaced.` and hex digits, and logs both paths. After a first
    issuance that was killed, the next run can need `--force`.
- **A full disk cost a certificate and its key.** `run` now writes 64 KB next to
  each output file before it orders a certificate, so a full disk or quota is
  found while nothing is lost. It also writes the new key to disk before the CA
  issues the certificate.
- **Two runs for the same files at the same time could leave a certificate and a
  key that do not belong together**, and both reported success. `run` now holds a
  lock for its `--key-output` from before it orders a certificate until both
  files are saved, and `finalize` holds one while it uses its key file. A second
  run with the same `--key-output` stops at once, before the CA issues anything.
  - A run that finds no renewal due does not need the lock.
  - Runs that share a key file with `--reuse-key` do not stop each other, unless
    they write the same certificate file.
  - The lock is on an empty file next to the key, `.acme-lock.` and 16 hex
    digits, which stays there. With `--reuse-key` there is one next to the
    certificate too. It does not block later runs, also not after a run was
    killed.
  - There are gaps. Runs continue without this protection, and without a
    warning, if they name the same key file with different paths, such as a link
    and the file itself; if they write the same certificate but different key
    files; if the lock file cannot be opened, for example because it belongs to
    another user after a run with `sudo`; and where file locks are not
    supported, such as on Windows and some network filesystems.
    `download-cert` does not use the lock.
- A `--key-output` file name longer than 228 bytes no longer makes `run` fail
  after the certificate was issued. Names of up to 255 bytes work.
- IP addresses and names longer than 64 bytes are no longer put in the CSR
  common name. Let's Encrypt rejects an IP address there.
- ACME servers whose directory has no `revokeCert` now work.

### Changed

- `list-profiles` prints the profiles sorted by name.
- Without `--force`, `run` replaces an existing key only if it belongs to the
  certificate at `--cert-output`. It compares an encrypted key with the help of
  the key password. If the two do not belong together or cannot be compared, it
  stops before it contacts the CA, even if no renewal is due yet. It also stops
  if there is an `.acme-old.` file and it is not clear which key belongs to the
  certificate. `--force` then renames that file and keeps it.
- `run` checks that both output files can be written, and that there are 64 KB of
  free space for each, before it orders a certificate. A symlink as `--key-output` was refused before too, but only
  after the certificate was issued. A key file that is itself a bind mount is
  now refused as well, because it cannot be replaced: mount its directory.
- On Linux, no command writes to system locations any more: kernel filesystems
  such as `/proc` and `/sys`, `/dev` except `/dev/shm`, `/boot`, the system
  `bin` and `sbin` directories, `/etc/passwd`, `/etc/group`, `/etc/shadow` and
  `.ssh` directories. There is no override. This includes
  `--cert-output /dev/stdout`, unless stdout is redirected to a file; use
  `--print-cert`.
- Building from source with `--no-default-features` now needs a TLS feature:
  `tls-aws-lc` (the default) or `tls-ring`.
- Building from a source checkout now stops at compiler warnings. If a newer
  compiler adds one, set `CARGO_BUILD_WARNINGS=allow` and
  `RUSTFLAGS="--cap-lints warn"`.

## [2.5.4] - 2026-12-29

### Changed

- **Minimum supported Rust version is now 1.101** (`rust-version` in
  `Cargo.toml`). CI and release container images are pinned to Rust 1.101 on
  Alpine 3.25 (`rust:1.101-alpine3.25`) and Debian trixie
  (`rust:1.101-trixie`), matching `Containerfile`; the armv7 musl-cross image
  digest is re-resolved and CodeQL installs stable explicitly instead of using
  the runner's older rustc.
- CI runner images move to `ubuntu-26.04` / `ubuntu-26.04-arm`, and pinned
  GitHub Actions move to their current releases (`upload-artifact` 7.0.2,
  `download-artifact` 8.0.2, `action-gh-release` 3.1.1, refreshed
  `dtolnay/rust-toolchain` SHA).
- Refreshed dependencies via `cargo update`: 154 packages move to the highest
  Rust 1.101-compatible versions. Direct bumps: `anyhow` 1.0.104 → 1.0.105,
  `clap` 4.6.7 → 4.6.10, `hickory-resolver` 0.26.3 → 0.26.4, `libc`
  0.2.189 → 0.2.192, `nix` 0.31.3 → 0.31.4, `pem` 4.0.0 → 4.0.1,
  `proptest` 1.11.0 → 1.12.0, `rcgen` 0.14.10 → 0.14.12, `serde`
  1.0.229 → 1.0.230, `serde_json` 1.0.151 → 1.0.157, `tokio` 1.53.1 →
  1.55.1, `toml` 1.1.6 → 1.2.3, `tracing` 0.1.44 → 0.1.45,
  `tracing-subscriber` 0.3.23 → 0.3.24, `url` 2.5.8 → 2.5.9, `zeroize`
  1.9.0 → 1.9.2. Security-relevant moves: `rustls` 0.23.45 → 0.23.49,
  `rustls-webpki` 0.103.15 → 0.103.17, `webpki-root-certs` 1.0.9 → 1.0.12,
  `ctutils` 0.4.2 → 0.4.9, `aws-lc-rs` 1.18.1 → 1.20.0, `aws-lc-sys`
  0.45.0 → 0.48.0.
- **RustCrypto major upgrade:** `ecdsa` 0.16 → 0.17, `ed25519-dalek` 2 → 3,
  `hmac` 0.12 → 0.13, `p256`/`p384`/`p521` 0.13 → 0.14, `rand_core`
  0.6 → 0.10, `rsa` 0.9 → 0.10 and `sha2` 0.10 → 0.11. This clears the
  remaining RustSec advisories: RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5 →
  0.7.12), RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.4 → 5.1.1), and
  RUSTSEC-2023-0071 (`rsa` 0.10.0 is patched, so the Marvin ignore is removed
  from `deny.toml` and `.cargo/audit.toml`). `rand_core` 0.10 removed `OsRng`;
  OS entropy now comes from `getrandom` 0.4's `SysRng` via `UnwrapErr`.
  `rsa` 0.10 deprecates the `RsaPrivateKey` alias (switched to
  `rsa::PrivateKey`) and exposes `PublicKeyParts::n_bytes`/`e_bytes` for JWK
  encoding; `p521` 0.14 makes `SigningKey` a direct alias, removing the P-521
  reconstruction workaround.
  The refreshed `cargo vet` exemption set (322 entries) covers the new
  versions.

## [2.5.3] - 2026-09-25

### Changed

- Refreshed dependencies via `cargo update`: 56 packages move, including five
  direct pins — `clap` 4.6.6 → 4.6.7, `hickory-resolver` 0.26.1 → 0.26.3,
  `rcgen` 0.14.9 → 0.14.10, `reqwest` 0.13.4 → 0.13.5, `toml` 1.1.4 → 1.1.6.
  TLS- and HTTP-relevant moves: `aws-lc-rs` 1.18.0 → 1.18.1, `aws-lc-sys`
  0.44.0 → 0.45.0, `hyper` 1.11.0 → 1.11.1, `hyper-rustls` 0.27.9 → 0.27.10,
  `quinn-proto` 0.11.17 → 0.11.18, `rustls-platform-verifier` 0.7.0 → 0.7.1,
  `tokio-rustls` 0.26.4 → 0.26.5. `base64` 0.22.1 and `pem` 3.0.6 leave the
  graph — every consumer is now on 0.23.1 and 4.0.0 — `synstructure` 0.14.0
  arrives with the `syn` 3 derive chain behind `yoke`/`zerofrom`, and
  `tinyvec_macros` is dropped. No source changes; the new versions are covered
  by the refreshed `cargo vet` exemption set (334 entries).
- SemVer-incompatible upgrades to `ecdsa` 0.17, `ed25519-dalek` 3.0, `hmac`
  0.13, `p256`/`p384`/`p521` 0.14, `rand_core` 0.10 and `sha2` 0.11 remain
  deferred: `rsa` 0.9.10 still requires `digest` 0.10 / `sha2` 0.10, and the
  JWS code feeds one `Sha256` type into both the `rsa` and `ecdsa` signing
  paths, so a partial bump forks the graph into two incompatible `digest`
  versions and fails to build. `crypto-common` 0.1.7 is held back for its own
  reason: it pins `generic-array` to `=0.14.7`, so taking it drags the graph
  backwards from 0.14.9. Both clear only once `rsa` 0.10 ships stable — as of
  2026-09-25 the newest `rsa` release is `0.10.0-rc.18`, and pre-releases are
  excluded.

## [2.5.2] - 2026-09-20

### Fixed

- **The standalone HTTP-01 challenge server could answer a valid CA
  validation probe with `404`.** It performed a single `read()` and
  treated whatever arrived in it as the complete request, so when TCP
  split the request line across segments the path match saw only a
  prefix and failed. The server now reads until the request line is
  complete (bounded by the same 5s deadline and 4096-byte buffer as
  before), so a fragmented or slowly-delivered probe is served
  correctly. Fails closed either way — the key authorization was never
  served to a partial request — so this is a reliability fix, not a
  security fix: the symptom was a silent, hard-to-diagnose failed
  issuance or renewal.
- **The HTTP-01 server could have its own response discarded when the
  peer was still sending.** Closing a socket with unread bytes in the
  receive buffer makes the kernel send `RST` instead of closing
  cleanly, which can throw away an already-written response before the
  peer reads it. A bounded drain now runs before close.

## [2.5.1] - 2026-09-20

### Fixed

- **Windows build was broken in 2.5.0.** The new ancestor-ownership
  types added for the hook-path check referenced the Unix-only `nix`
  crate without a `#[cfg(unix)]` gate, so the Windows (MSVC) build
  failed outright; the release pipeline's "Create Release" step never
  ran, so no 2.5.0 GitHub Release was published. No functional change
  on any platform where 2.5.0 actually built.
- `cargo vet` was missing an exemption entry for the `temp-env`
  dev-dependency (added in 2.4.3 for the config-mode env-reset test),
  failing the CI supply-chain audit job.

## [2.5.0] - 2026-09-20

### Security

- **Hook-path validation now checks ancestor-directory ownership, and
  walks both the configured (lexical) and symlink-resolved ancestor
  chains.** This closes the residual W1 (2.4.2) left open: an attacker
  who owned any ancestor directory of a configured hook script — not
  only one with insecure permission bits — could still substitute the
  script, whether directly or via a symlink/hardlink to some other,
  already-trusted executable, since swap capability always requires
  control of the entry's own lexical parent directory.
  `revalidate_hook` (2.4.2) already refuses any *attacker-owned*
  substituted content; this closes the substitution primitive itself,
  matching the design intent from the original review. The remaining
  residual is the unavoidable `stat`(2)→`execve`(2) race — the kernel
  re-resolves the path a second time at spawn, and closing that window
  needs exec-by-fd (`fexecve`/`execveat`), which cannot be expressed
  without `unsafe`, forbidden crate-wide. Revalidating immediately
  before every spawn (2.4.2) narrows this from the flow's full duration
  to microseconds, the strongest mitigation available in safe Rust.

### Changed

- **BREAKING:** every directory above a hook script, up to `/`, must
  now be owned by the effective user or root, in addition to the
  existing not-group/world-writable check. A hook that lives under a
  directory owned by a different account than the one running
  `acme-client-rs` — even one with otherwise-correct permission bits —
  now hard-fails by default. Standard single-user deployment layouts
  are unaffected. Override with `--unsafe-hooks` /
  `ACME_UNSAFE_HOOKS=1` / `[global] unsafe_hooks=true` if you cannot
  immediately re-home or `chown` the hook's directory chain — but note
  that flag does not add any protection of its own.

## [2.4.3] - 2026-09-20

### Changed

- **CA-controlled text in ARI renewal-window validation errors is now
  sanitized.** `RenewalInfo::validate_window`'s three interpolations (the
  start/end timestamps and the inverted-window error) now route through
  the same `sanitize::untrusted_inline` guard used everywhere else CA text
  reaches an error or log message, instead of being the one sink in that
  tier that did not. `tracing-subscriber`'s requirement floor is raised
  to the exact locked `0.3.23`, and a new test drives a real subscriber to
  confirm its message-field escaping actually behaves as assumed, rather
  than trusting the dependency floor alone. Adversarial review found the
  originally filed report on this incidental/incomplete rather than a
  live gap - not a vulnerability fix, but real defense-in-depth.
- **Config-mode env-var reset now also covers
  `--generate-account-key-if-missing` and `--account-key-algorithm`.**
  Previously, once a config file was loaded, `ACME_GENERATE_ACCOUNT_KEY_IF_MISSING`
  and `ACME_ACCOUNT_KEY_ALGORITHM` could still silently apply instead of
  being reset to their defaults like every other non-secret env var in
  config mode.
  **Upgrade note (config-mode users only):**
  - If you relied on `ACME_GENERATE_ACCOUNT_KEY_IF_MISSING=1` *together
    with* `--config`/`ACME_CONFIG`, it no longer bootstraps the account
    key; set `generate_account_key_if_missing = true` in the config file
    (or drop `--config` for that invocation) instead.
  - A config value of `account_key_algorithm` (or
    `generate_account_key_if_missing`) of `false`/omitted is now
    authoritative even when an env var says otherwise - previously only
    an explicit `true` in the config file applied.
  - An invalid `account_key_algorithm` in the config file is now a hard
    error even when `--account-key-algorithm` is also passed on the CLI
    (previously silently ignored in that combination).
- **CI/release reproducibility.** The floating `rust:alpine` container tag
  (release + CI musl legs) is pinned to `rust:1.98-alpine3.23`, matching
  `Containerfile`'s existing pin. `dtolnay/rust-toolchain@master` and every
  `actions/*`/`softprops/*` step across all workflows are pinned to commit
  SHAs instead of mutable tags/branches. Release artifacts now ship
  `SHA256SUMS` alongside the tarballs. Adversarial review rejected the
  originally filed report here too (Docker Hub and GitHub's own runner
  images are already-trusted infrastructure) - this is reproducibility
  hardening for the release pipeline, not a vulnerability fix.

## [2.4.2] - 2026-09-20

### Security

- **Cleanup-drain DNS hook spawn now re-validates ownership/permissions
  immediately before exec, closing the last unguarded hook spawn site.**
  `cleanup.rs`'s `CleanupAction::DnsRecord` arm — reached only from the
  SIGINT drain and the top-level error-recovery path — previously spawned
  the configured `--dns-hook` script without re-running the ownership/
  permission check that every other hook spawn site already performs. An
  attacker who could win a race to substitute an attacker-owned hook script
  between registration and drain (a window bounded by `--challenge-timeout`,
  default 300s, plus `--dns-wait`) could get that script executed, commonly
  as the operator (often root). `CleanupRegistry::run_all_sync` now takes
  the same `--unsafe-hooks` policy the rest of the codebase already threads
  through, and revalidates the hook path immediately before spawning; on
  violation, the cleanup is skipped with a warning naming the hook and the
  DNS record that must be removed manually, rather than executing an
  untrusted script as a privileged user. No behavior change for hooks that
  keep their registered ownership/permissions throughout a run.

### Documentation

- Noted a residual gap in the hook-path validation: directories *above* a
  hook script are checked for group/world write access but not (yet)
  cross-checked against the effective uid or root — an attacker who owns
  an ancestor directory can still substitute the hook. `--unsafe-hooks`
  does not mitigate this; operators should ensure every directory in a
  hook's path is owned by the user running `acme-client-rs` or by root.
  Tracked for a stricter (breaking) fix in a future minor release.
- Documented that hook ownership/permission validation — including the
  above revalidation — is a no-op on Windows; the shipped
  `acme-client-rs-windows-x86_64-msvc.zip` build only ever emits a
  one-time stderr advisory.

## [2.4.1] - 2026-09-18

### Security

- **Locked `rustls` bumped to 0.23.45 for RUSTSEC-2026-0285.** The previously
  locked 0.23.43 accepted TLS 1.3 handshake messages sent at the wrong
  encryption level when they followed a key-changing message in the same record
  ([GHSA-2mjx-qc3c-rqvc](https://github.com/rustls/rustls/security/advisories/GHSA-2mjx-qc3c-rqvc)),
  so a peer could send messages that RFC 8446 §5.1 requires to be rejected. The
  handshake transcript stays authenticated, so a network-position attacker
  cannot alter or complete a handshake. 0.23.45 is the first patched release;
  the bump is lockfile-only, with no source changes.

## [2.4.0] - 2026-08-27

### Security

- **Text supplied by the ACME server is now scrubbed before it reaches the
  terminal.** A hostile or compromised CA controls the bytes in problem-document
  `detail` fields, directory profile names and descriptions, the ARI
  `explanationURL`, unknown challenge/error type strings, and the certificate
  body printed by `--print-cert`. Those were rendered verbatim, so a CA could
  emit ANSI escape sequences and carriage returns that drive the operator's
  terminal or overwrite log lines. Control characters are now replaced with `·`
  in text output. JSON output was never affected (`serde_json` escapes them).
- **Error output from ACME problem documents is now bounded.** The structured
  branch bypassed the existing 1 KB response-body cap, so a CA could flood
  stderr with an arbitrarily large `detail`. Both the field and the rendered
  subproblem list (max 10) are now capped.
- **The built-in HTTP-01 challenge server sends the full OWASP header set** —
  adding `X-Frame-Options`, `Content-Security-Policy`, `Permissions-Policy`,
  `Cross-Origin-Resource-Policy`, `X-Permitted-Cross-Domain-Policies` and
  `X-DNS-Prefetch-Control` to the headers already sent. HSTS is deliberately
  omitted: RFC 6797 §7.2 requires user agents to ignore it over the plaintext
  that HTTP-01 mandates.
- Debug builds now assert that no terminal-steering bytes reach stdout, so a
  future unsanitized output site fails in tests rather than silently shipping.

`--print-cert` output is unchanged for any legitimate certificate: scrubbing
preserves `\n`, `\t` and CRLF pairs, so both LF- and CRLF-encoded PEM remain
byte-identical and still pipe into `openssl x509`. The certificate written to
disk was never modified.

### Added

- `cargo vet` runs in CI as a blocking supply-chain gate, with the
  `supply-chain/` audit configuration committed. `cargo machete` (unused
  dependencies) and `cargo geiger` (transitive `unsafe` census) run as
  informational, non-blocking steps.
- A scheduled, non-blocking `cargo-mutants` workflow covering the boundary
  validators, the output scrubber and the ARI renewal decision.
- Property-based tests (`proptest`) over DNS/token validation, the scrubber and
  the ARI renewal-instant selector.
- Audit sets from Google, ISRG, Zcash and Embark Studios are imported into
  `cargo vet`, replacing 24 of the blanket `cargo vet init` exemptions with
  real review — including the `hmac`, `signature`, `rand_core`, `rand_chacha`
  and `fiat-crypto` crates behind key generation and JWS signing.
- A blocking documentation lint (`tests/lint-docs.py`) checks README.md,
  README.RUS.md and the Docker Hub description against the binary, the release
  workflows and each other: example flags must exist, subcommand rows must list
  what `clap` reports as required, internal anchors must resolve, every
  published release artifact and every `ACME_` environment variable must appear
  in the reference tables, the config example must match `generate-config`, and
  the two READMEs must stay structurally identical. Ground truth comes from
  invoking the binary, so the lint follows the CLI as it changes.

### Changed

- **BREAKING: `revoke-cert`, `pre-authorize`, `show-dns-persist-01` and
  `key-rollover` no longer register an ACME account implicitly.** These
  commands previously called `newAccount` to resolve the account URL, which
  both created an account for an unregistered key and asserted
  `termsOfServiceAgreed: true` on the operator's behalf. They now use an
  `onlyReturnExisting` lookup (RFC 8555 §7.3.1) and fail with a directive
  error if no account exists. Pass `--account-url` if you already know it, or
  the new per-command `--agree-tos` flag to opt in to registration. `run` and
  `account` are unaffected — registration is their intent.
- `--dns-propagation-concurrency` is now a non-zero integer. `0` is rejected by
  the CLI and by config-file parsing.
- **Minimum supported Rust version is now 1.98** (`rust-version` in `Cargo.toml`).
  The crate adopts `str::strip_circumfix`, stabilised in 1.98.
- The `rust-toolchain.toml` pin was removed; CI now builds on whatever `stable`
  resolves to, per RUST_GUIDELINES §12.
- `show-dns-persist-01` and the TLS-ALPN-01 instructions now also print the
  `acmeIdentifier` extension OID (`1.3.6.1.5.5.7.1.31`) alongside the hex value.
- Interrupting with Ctrl-C now reports how many cleanup actions are pending and
  that a second Ctrl-C aborts immediately, instead of a bare message.
- Refreshed dependencies via `cargo update`. The security-relevant moves are
  `rustls-webpki` 0.103.14 → 0.103.15 (certificate path validation) and
  `aes-gcm` 0.11.0 → 0.11.1; `h2` 0.4.17 → 0.4.18 covers the HTTP/2 client.

### Fixed

- **`--dns-propagation-concurrency 0` deadlocked the client permanently.** The
  value became a `Semaphore` permit count, so every propagation task waited
  forever — after the DNS TXT records had already been published, and with no
  timeout on that path. The type now makes zero unrepresentable.
- **Challenge cleanup no longer depends on Ctrl-C.** The cleanup registry was
  drained only by the SIGINT handler, so an ordinary error return exited
  without rolling back published TXT records or on-disk challenge files. Four
  comments claimed a `Drop`-based rollback that never existed; all are
  corrected. Pre-authorization failure paths now route through the shared
  cleanup helper, so a failed dns-01 pre-authorization removes its TXT record
  on the spot instead of relying on the process-exit drain.
- **A broken stdout pipe no longer reports success for a failed issuance.**
  `… | head` triggered `exit(0)` mid-flow, skipping cleanup and returning 0
  for an issuance that never completed. Writes are now suppressed after a
  broken pipe and the flow runs to its real conclusion; `--output-format json`
  and `--print-cert` exit non-zero if their payload was lost.
- Authorization and challenge polling now honor the server's `Retry-After`
  (RFC 8555 §7.5.1), bounded by both the 5-minute cap and the remaining
  `--challenge-timeout` budget. `Retry-After` in HTTP-date form is now parsed;
  a stale date falls back to the default cadence instead of busy-polling.
- Cleanup handles are now completed after teardown on both the HTTP-01 and DNS
  paths, so a later SIGINT or the process-exit drain cannot re-fire cleanup for
  a resource that was already released.
- An invalid `dns_check_mode` in a config file is now a hard error instead of a
  warning that silently fell back to the default.
- `list-profiles` error bodies are sanitized through `truncate_for_log`,
  matching every other error path; ANSI escapes in a proxy error page can no
  longer reach the terminal.
- `AcmeClient::new` validates its own directory URL instead of relying on
  callers, and the account key's zeroization guarantee is now pinned by a
  compile-time assertion.
- Corrected three `cancel-safe` annotations on `order`, `get-authz` and
  `poll-order`, which called methods documented as NOT cancel-safe.
- Unbalanced IPv6 brackets in an identifier (`[::1` or `::1]`) are now rejected
  instead of being silently reinterpreted as a DNS name.
- Moved blocking filesystem work off the async runtime: the world-readable
  permission check and the HTTP-01 challenge-file write now run on the blocking
  pool. HTTP-01 cleanup is registered before the file is written, so a
  cancellation in that window cannot leak a challenge token.

## [2.3.4] - 2026-08-20

### Changed

- Refreshed dependencies via `cargo update`. Security- and TLS-relevant
  moves: `aws-lc-rs` 1.17.3 → 1.18.0, `aws-lc-sys` 0.43.0 → 0.44.0,
  `rustls-webpki` 0.103.13 → 0.103.14, `h2` 0.4.15 → 0.4.17,
  `quinn-proto` 0.11.16 → 0.11.17. Direct pins bumped to `base64` 0.23,
  `pem` 4, `clap` 4.6.6, `rcgen` 0.14.9. No source changes — this
  release is dependency and toolchain maintenance only.
- Rust toolchain pinned to 1.97.1 (`rust-toolchain.toml` and all CI
  build images), the current stable.
- macOS release builds moved off the deprecated `macos-14` runner to
  `macos-26`. GitHub fully retires the Sonoma images after 2026-11-02;
  `build-macos-x86_64` already cross-compiles to
  `x86_64-apple-darwin`, so it never depended on an Intel host.
- SemVer-incompatible upgrades to `ecdsa` 0.17, `ed25519-dalek` 3.0,
  `hmac` 0.13, `p256`/`p384`/`p521` 0.14, `rand_core` 0.10, `sha2`
  0.11, and `crypto-common` 0.1.7 remain deferred. `rsa` 0.9.10 still
  requires `digest` 0.10 / `sha2` 0.10, and the JWS code feeds one
  `Sha256` type into both the `rsa` and `ecdsa` signing paths, so a
  partial bump forks the graph into two incompatible `digest` versions
  and fails to build. This set can only move once `rsa` supports
  `digest` 0.11.

## [2.2.5] - 2026-06-10

### Changed

- Refreshed transitive dependencies via `cargo update`: `http` 1.4.1 →
  1.4.2, `js-sys` 0.3.99 → 0.3.100, `regex-syntax` 0.8.10 → 0.8.11,
  `uuid` 1.23.2 → 1.23.3, `wasm-bindgen` (and `-futures`, `-macro`,
  `-macro-support`, `-shared`) 0.2.122 → 0.2.123 / 0.4.72 → 0.4.73,
  `web-sys` 0.3.99 → 0.3.100, `zerocopy` (and `zerocopy-derive`) 0.8.50
  → 0.8.52. No direct dependency bumps; all top-level pins in
  `Cargo.toml` were already at the latest published version of their
  pinned major. SemVer-incompatible upgrades to `hmac` 0.13, `rand_core`
  0.10, `sha2` 0.11, and `crypto-common` 0.1.7 are deferred — the
  RustCrypto stack used here (`ecdsa`, `p256`/`p384`/`p521`, `rsa`,
  `pkcs8`, `ed25519-dalek`, `rcgen`, `scrypt`) still pins the old
  majors, so bumping in isolation would break the build.

## [2.2.4] - 2026-06-04

### Changed

- Refactored `cmd_run` into per-phase modules (`preflight`,
  `account_step`, `order_step`) plus a `RunContext::build` constructor.
  `cmd_run` is now a thin dispatcher: preflight → context build →
  renewal check → account → optional preauth → order → authorize →
  finalize. Pure motion — no behavior change, no CLI/config/output
  change. Removed a redundant wildcard-compatibility check that ran
  twice on every invocation.

## [2.2.3] - 2026-06-04

### Documentation

- Added `CHANGELOG.md` (Keep a Changelog 1.1.0), backfilling 2.2.0–2.2.2.

### Tests

- Integration smoke tests for `--generate-account-key-if-missing`: TC-22b
  exercises the auto-generate happy path; TC-22c is a control case asserting
  that the default behavior (no flag) still errors out when the account key
  is missing.

## [2.2.2] - 2026-06-04

### Changed

- Refreshed transitive dependencies via `cargo update`: `bitflags`
  2.11.1 → 2.12.1, `log` 0.4.30 → 0.4.32, `yoke` 0.8.2 → 0.8.3. No direct
  dependency bumps; all top-level pins in `Cargo.toml` were already at the
  latest published version of their pinned major.

## [2.2.1] - 2026-06-04

### Added

- `--generate-account-key-if-missing` flag (env
  `ACME_GENERATE_ACCOUNT_KEY_IF_MISSING`, config `[run]
  generate_account_key_if_missing`) on the `run` subcommand. When set and
  the configured `--account-key` path does not exist, a fresh account key
  is generated in PKCS#8 PEM at that path before the ACME client is built.
  Honors `--account-key-password*` for at-rest encryption. Default behavior
  is unchanged: missing account key still errors out.
- `--account-key-algorithm <es256|es384|rsa2048|rsa3072|rsa4096>` flag
  (env `ACME_ACCOUNT_KEY_ALGORITHM`, config `[run]
  account_key_algorithm`) controlling the algorithm used when
  auto-generating. Defaults to `es256`. Has no effect unless the
  auto-generate flag is set.

### Documentation

- README "Single-command container usage" subsection documenting the
  one-shot `podman run` flow that combines account-key bootstrap and
  certificate issuance.
- `acme-client-rs.toml.example` entries for both new keys.

## [2.2.0] - 2026-06-04

### Changed

- HTTP client switched from OpenSSL-backed `reqwest` to `rustls`
  (`webpki-root-certs`), removing the OpenSSL runtime dependency. CI
  license allowlist updated to include CDLA-Permissive-2.0.

[Unreleased]: https://github.com/andrico21/acme-client-rs/compare/2.5.5...HEAD
[2.5.5]: https://github.com/andrico21/acme-client-rs/compare/2.5.4...2.5.5
[2.5.4]: https://github.com/andrico21/acme-client-rs/compare/2.5.3...2.5.4
[2.5.3]: https://github.com/andrico21/acme-client-rs/compare/2.5.2...2.5.3
[2.5.2]: https://github.com/andrico21/acme-client-rs/compare/2.5.1...2.5.2
[2.5.1]: https://github.com/andrico21/acme-client-rs/compare/2.5.0...2.5.1
[2.5.0]: https://github.com/andrico21/acme-client-rs/compare/2.4.3...2.5.0
[2.4.3]: https://github.com/andrico21/acme-client-rs/compare/2.4.2...2.4.3
[2.4.2]: https://github.com/andrico21/acme-client-rs/compare/2.4.1...2.4.2
[2.4.1]: https://github.com/andrico21/acme-client-rs/compare/2.4.0...2.4.1
[2.4.0]: https://github.com/andrico21/acme-client-rs/compare/2.3.4...2.4.0
[2.3.4]: https://github.com/andrico21/acme-client-rs/compare/2.3.3...2.3.4
[2.2.5]: https://github.com/andrico21/acme-client-rs/compare/2.2.4...2.2.5
[2.2.4]: https://github.com/andrico21/acme-client-rs/compare/2.2.3...2.2.4
[2.2.3]: https://github.com/andrico21/acme-client-rs/compare/2.2.2...2.2.3
[2.2.2]: https://github.com/andrico21/acme-client-rs/compare/2.2.1...2.2.2
[2.2.1]: https://github.com/andrico21/acme-client-rs/compare/2.2.0...2.2.1
[2.2.0]: https://github.com/andrico21/acme-client-rs/compare/2.1.5...2.2.0
