# Lint migration: task file

Move this repository to the strictest lint profile that stable Rust 1.101 has: the one in the [universal Rust guidelines](https://github.com/andrico21/rust-guidelines). 10 tasks in 3 pull requests. Apply it **after** [`PQC-PHASE-0.md`](PQC-PHASE-0.md) and [`PATH-GUARD.md`](PATH-GUARD.md) and **before** phase 1 of [`PQC-PLAN.md`](PQC-PLAN.md), with no other code change in between.

Every command, fingerprint and expected result below comes from a real run. Only the documentation in Task 9 is yours to write.

## What happens

Before the migration, the code breaks the new profile in 3,563 places. Task 1 switches the profile on with 63 temporary exceptions, which look like this in `Cargo.toml`:

```toml
min_ident_chars = "allow" # lint-migration
```

Each later task fixes the code first and removes its exceptions, until none are left. A removed exception can never come back unnoticed, because the build then fails.

| Pull request | Tasks | How | Exceptions left |
|---|---|---|---|
| 1. Profile and code | 1 to 5 | scripts and patches | 12 |
| 2. Tests, layout, names | 6 to 8 | patches and scripts | 3 |
| 3. Documentation | 9 and 10 | **written by you** | 0 |

The files in [`lint-migration/`](lint-migration) belong to this task file: the patches, the helper `lint.py`, and `names.txt`, the table of new variable names. Task 10 deletes them.

**Changes in behaviour.** There are only two, both in the changelog: a very large `--challenge-timeout` or `--dns-wait` no longer makes the client panic, and `list-profiles` prints its text output sorted by name.

## Rules

1. Do the tasks **in order**, one commit per task (Task 9 has eight). Run each command block as it is. If your own instructions require a trailer such as `Co-Authored-By`, add it to the commit messages.
2. **Compare the fingerprint.** Each commit in Tasks 1 to 8 comes with a command that prints a fingerprint of `src/`. If it differs from the one shown, stop: something is not as it was in the tested run, and later patches will not apply.
3. **Never** use `#[allow]`, and never add a line to `[lints]` in `Cargo.toml` or weaken `clippy.toml`. Never add an `#[expect]` yourself: all that are needed are in the patches.
4. **Never** change a test, an expected result, a patch, `lint.py` or `names.txt` to make a check pass. Never use `--force` or `--no-verify`.
5. Change only what the task says. If you notice another problem, write it in your report.
6. Do not push, tag, publish or change the version. The maintainer does that. The only tag you create is the local `lint-migration-start`.

**One known exception.** Tests that start hook scripts sometimes fail because of a race between tests ("Text file busy"). Their names start with `cleanup::tests::` or `handlers::hooks::tests::`. If `check` fails **only** in such tests, run it again, at most twice, and mention it in your report. If it still fails, stop.

**Stop and report**, without trying your own fix, if:
- a patch does not apply, or a fingerprint differs;
- a command prints `THE CODE DOES NOT COMPILE` or `BY HAND`, except where this file says so;
- a result differs from "Expected" in more than line numbers, durations and process ids;
- a command needs something that is not installed.

In the report, give the task number, the command and its last 30 lines of output.

**To undo** a task that is not committed yet: `git restore --staged --worktree .`, then `git status --short` and delete the new files that the task created. To undo a finished task, use `git revert <commit>`, latest task first.

**The helper.** `python3 lint-migration/lint.py` has these commands. One run of clippy takes 10 to 20 seconds, and some commands need several.

| Command | What it does |
|---|---|
| `open <lint>...` | Removes temporary exceptions and lists what now fails. This is the "red" step. |
| `list <lint>...` | Lists what fails for these lints. `0 left` is the "green" result. |
| `fix <lint>...` | Applies the fixes that clippy suggests, plus a few that the helper knows. |
| `imports` | Turns long paths such as `std::fs::write(..)` into imports. |
| `names` | Renames one-letter variables. |
| `docs <file>` | Lists missing documentation in a file, and fails if you changed code there. |
| `check` | Everything: format, clippy for three builds, tests, docs, the repository's own checks, `--help` unchanged, no new exceptions, profile not weakened. |

## Task 1: switch the profile on

You need Linux, **Rust exactly 1.101.0** with `rustfmt` and `clippy`, a C compiler, Python 3, `cargo-deny` and about 8 GB of free disk space. Podman is needed only for the final check. Other Rust versions report other lints, so the fingerprints would differ.

**Step 1: check the starting point.** This must print `BASELINE OK`. Otherwise phase 0 or the path guard is missing, the code has changed since, the Rust version is wrong, or `git status` shows uncommitted changes: stop. The working tree must be clean, because the commit commands below include every changed file. Do not discard changes that are not yours.

```sh
[ "$(git rev-parse HEAD:src HEAD:tests | tr '\n' ' ')" = "7735e5244bed9e91519c0b342ea8c0c7113a06c4 39ba91df7cb42e6c8c4dee840167bffbf7ac8d51 " ] && git diff --quiet HEAD && cargo clippy --version | grep -q ' 0.1.101 ' && ls lint-migration/lint.py && echo 'BASELINE OK'
```

**Step 2: create the branch and apply the patch.**

```sh
git switch -c lint/1-profile
git apply --index lint-migration/00-setup.patch
python3 lint-migration/lint.py save-help
```

The patch
- replaces the lint tables in `Cargo.toml` and the settings in `clippy.toml` with those of the guidelines, plus the temporary exceptions;
- lists the dependencies that exist in two versions, with the reason, in `clippy.toml` and `deny.toml`. Any new duplicate now fails;
- adds the package description, keywords and categories to `Cargo.toml`;
- makes warnings errors in every build (`.cargo/config.toml`);
- pins Rust 1.101.0 in CI and in the container build, and adds clippy for the release build to CI. Without the pin, each new Rust release could break the build without any change here;
- repairs four broken links in code documentation.

**Step 3: check and commit.** The tag marks the state that `check` compares with.

```sh
cargo clippy --locked --all-targets && cargo deny --locked check bans && cargo doc --quiet --locked --no-deps
```

**Expected:** clippy ends with `Finished`, cargo-deny with `bans ok`, and `cargo doc` prints nothing. Only then commit:

```sh
git commit -qm 'build: adopt the complete lint profile with temporary exceptions'
git tag lint-migration-start
grep -c '= "allow" # lint-migration' Cargo.toml; git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `63`, then `9dd0f32d5cc6`.

## Task 2: fixes that clippy suggests

16 lints whose fix is mechanical, such as `core::` instead of `std::` and full stops at the end of doc comments.

**Step 1: remove the exceptions, see them fail, and fix them.**

```sh
sed -i 's/^#!\[forbid(unsafe_code)\]$/&\n\nextern crate alloc;/' src/main.rs
LINTS="std_instead_of_core std_instead_of_alloc unused_trait_names assertions_on_result_states rest_pattern_accessible_field uninlined_format_args unseparated_literal_suffix missing_const_for_fn non_ascii_literal inline_trait_bounds let_underscore_drop return_and_then doc_paragraphs_missing_punctuation default_numeric_fallback closure_returning_async_block wildcard_imports"
python3 lint-migration/lint.py open $LINTS | tail -n 2 | cut -c1-60
python3 lint-migration/lint.py fix $LINTS | tail -n 2 | cut -c1-60
python3 lint-migration/lint.py fix unused_imports $LINTS | tail -n 1 | cut -c1-60
```

**Expected:** `583 left: ...` with `unused_extern_crates (1)`, then `0 left: ...` with `unused_imports (2)`, then only `0 left: ...`.

**Step 2: commit.**

```sh
git commit -qam 'refactor: apply the mechanical lint fixes'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `a03367de34c4`.

## Task 3: imports instead of long paths

**Step 1: remove the exceptions and see them fail.**

```sh
python3 lint-migration/lint.py open redundant_imports absolute_paths | tail -n 1
```

**Expected:** `714 left: redundant_imports, absolute_paths`.

**Step 2: fix what the script can prove to be safe.** It leaves out code for one platform only, because clippy on Linux cannot check the other platforms. Here, **`BY HAND` lines are expected**: Step 3 covers them.

```sh
python3 lint-migration/lint.py imports | tail -n 2
python3 lint-migration/lint.py fix redundant_imports unused_qualifications unused_imports unused_trait_names | tail -n 2
python3 lint-migration/lint.py imports > .git/imports.txt; grep -c 'BY HAND' .git/imports.txt
python3 lint-migration/lint.py fix redundant_imports unused_qualifications unused_imports | tail -n 2
```

**Expected:** the third command prints `49`, and the last one `5 left: ...` and `absolute_paths (49)`.

**Step 3: apply the rest as a patch.** It also joins two versions of the output function in `src/output.rs`. One of them existed only in release builds, so neither the tests nor clippy ever saw it.

```sh
git add -u && git apply --index lint-migration/01-imports.patch
python3 lint-migration/lint.py list redundant_imports absolute_paths unused_imports
```

**Expected:** `0 left`. Only then commit:

```sh
git commit -qam 'refactor: import names instead of writing long paths'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `a874f227edaf`.

## Task 4: ignored results, and a crash

**Step 1: make ignored results visible.** `let _: Type = ...` and `drop(...)` now show where a result is ignored on purpose.

```sh
python3 lint-migration/lint.py open unused_results | tail -n 1
python3 lint-migration/lint.py fix unused_results | tail -n 2
python3 lint-migration/lint.py fix unused_qualifications | tail -n 1
python3 lint-migration/lint.py list unused_results absolute_paths
```

**Expected:** `68 left`, then `0 left: unused_results` with 13 new `unused_qualifications`, then `0 left` twice. Only then commit:

```sh
git commit -qam 'refactor: make ignored results explicit'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `a893de0c27a6`.

**Step 2: see the crash in a test.** The polling loops compute their end as `Instant::now() + Duration::from_secs(...)`. With a very large `--challenge-timeout` that overflows, and the client panics. The patch adds the same calculation as a type of its own, with tests.

```sh
git apply --index lint-migration/02-timeout-test.patch
cargo test --locked deadline 2>&1 | grep -E '^test |overflow|^test result'
```

**Expected:** `the_largest_limit_does_not_overflow ... FAILED` with `overflow when adding duration to instant`. Two other tests pass.

**Step 3: fix it.**

```sh
git apply --index lint-migration/02-timeout-fix.patch
cargo test --locked deadline 2>&1 | grep -E '^test |^test result'
```

**Expected:** `3 passed; 0 failed`. Only then commit:

```sh
git commit -qm 'fix: do not panic on a very large timeout'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `ccdb781f3a6d`. This task therefore has two commits.

## Task 5: the changes that needed judgement

Arithmetic that can overflow, conversions, reused variable names, hidden error causes, and code for Windows and macOS that would no longer compile there. This is the patch the maintainer must review most carefully.

```sh
python3 lint-migration/lint.py open unnameable_types allow_attributes allow_attributes_without_reason arithmetic_side_effects as_conversions create_dir decimal_literal_representation else_if_without_else integer_division integer_division_remainder_used iter_over_hash_type let_underscore_must_use let_underscore_untyped map_err_ignore missing_inline_in_public_items modulo_arithmetic multiple_inherent_impl needless_pass_by_ref_mut option_if_let_else or_fun_call ref_option ref_patterns renamed_function_params shadow_reuse shadow_same shadow_unrelated similar_names single_char_lifetime_names struct_excessive_bools tests_outside_test_module unnecessary_wraps unwrap_in_result | tail -n 1 | cut -c1-40
git apply --index lint-migration/03-judgement.patch
python3 lint-migration/lint.py list unnameable_types allow_attributes allow_attributes_without_reason arithmetic_side_effects as_conversions create_dir decimal_literal_representation else_if_without_else integer_division integer_division_remainder_used iter_over_hash_type let_underscore_must_use let_underscore_untyped map_err_ignore missing_inline_in_public_items modulo_arithmetic multiple_inherent_impl needless_pass_by_ref_mut option_if_let_else or_fun_call ref_option ref_patterns renamed_function_params shadow_reuse shadow_same shadow_unrelated similar_names single_char_lifetime_names struct_excessive_bools tests_outside_test_module unnecessary_wraps unwrap_in_result | cut -c1-40
```

**Expected:** first `339 left: ...`, then `0 left: ...` and nothing after it.

```sh
python3 lint-migration/lint.py check
```

**Expected:** `283 tests passed, 12 temporary exceptions left` and `ALL CHECKS PASSED`. Only then commit:

```sh
git commit -qam 'refactor: handle overflow, conversions and hidden errors explicitly'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `3fe456a46757`.

**This is the end of pull request 1.** Report, then continue on a new branch: `git switch -c lint/2-layout`.

## Task 6: exceptions for tests

Tests may fail by panicking, and nobody reads an `# Errors` section on a test. The patch says so once per test module, with a reason.

```sh
python3 lint-migration/lint.py open panic_in_result_fn | tail -n 1
git apply --index lint-migration/04-tests.patch
python3 lint-migration/lint.py list panic_in_result_fn | head -n 1
```

**Expected:** `131 left: panic_in_result_fn`, then `0 left: panic_in_result_fn`. Only then commit:

```sh
git commit -qam 'test: state the lint exceptions of each test module'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `b70e13c18aaf`.

## Task 7: file layout

The profile wants no `mod.rs`, no inline modules except tests, and no code in files that only declare modules. The patch moves code and widens field visibility. It changes no logic.

```sh
LINTS="definition_in_module_root field_scoped_visibility_modifiers inline_modules mod_module_files too_long_first_doc_paragraph multiple_crate_versions cargo_common_metadata"
python3 lint-migration/lint.py open $LINTS | tail -n 2 | cut -c1-90
git apply --index lint-migration/05-layout.patch
python3 lint-migration/lint.py list $LINTS | cut -c1-90
```

**Expected:** `119 left: ...` with `mixed_attributes_style (1)`, then only a line that starts with `0 left`. Only then commit:

```sh
git commit -qam 'refactor: one file per module, no mod.rs'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `b5fed644e6fe`.

## Task 8: names

`names` takes the new names from `lint-migration/names.txt`. It refuses a name that the function already uses.

```sh
python3 lint-migration/lint.py open min_ident_chars | tail -n 1
python3 lint-migration/lint.py names
python3 lint-migration/lint.py check
```

**Expected:** `347 left: min_ident_chars`, then `0 left` twice and no `BY HAND` line, then `283 tests passed, 3 temporary exceptions left` and `ALL CHECKS PASSED`. Only then commit:

```sh
git commit -qam 'refactor: give one-letter variables a name'
git rev-parse HEAD:src | cut -c1-12
```

**Expected:** `621a34ea62ad`.

**This is the end of pull request 2.** Report, then continue on a new branch: `git switch -c lint/3-docs`.

## Task 9: documentation

Here you write text. **Only lines that start with `///` or `//!` may change.** There are 462 items without documentation, and 208 functions whose documentation lacks an `# Errors` or `# Panics` section.

**Step 1: remove the last exceptions.** Clippy now fails until the last file is done, so `check` works again only in Task 10.

```sh
python3 lint-migration/lint.py open missing_docs_in_private_items missing_errors_doc missing_panics_doc | tail -n 1
```

**Expected:** `670 left: ...`

**Step 2: work through the files**, one group and one commit at a time. Do not write a script that generates the text.

| Commit | Files (missing docs + missing sections) |
|---|---|
| 1. Keys and certificates | `account_key.rs` (1+2), `cert_info.rs` (0+2), `csr.rs` (2+5), `jws.rs` (18+13) |
| 2. Challenges | `challenge/`: `dns01.rs` (0+3), `dns_persist01.rs` (2+3), `http01.rs` (0+6), `key_auth.rs` (0+1), `tlsalpn01.rs` (0+2) |
| 3. Safety | `cleanup.rs` (16+0), `dns_check.rs` (9+5), `fs_secure.rs` (5+9), `hook_check.rs` (4+4), `output.rs` (3+0), `path_guard.rs` (0+3), `sanitize.rs` (2+0) |
| 4. Options | `cli.rs` (2+1), `cli_config.rs` (13+9), `config.rs` (4+1), `defaults/global.rs` (1+0), `defaults/run.rs` (6+0), `main.rs` (6+3), `run_dispatch.rs` (15+8) |
| 5. ACME client | `client/`: `acme.rs` (20+25), `http_transport.rs` (9+5), `net_policy.rs` (8+0), `url_validation.rs` (0+5) |
| 6. Types | `types.rs` (129+13) |
| 7. Commands | `handlers/`: `account.rs` (4+4), `cert.rs` (2+2), `challenge.rs` (4+4), `common.rs` (0+4), `config.rs` (44+3), `hooks.rs` (3+6), `order.rs` (7+7) |
| 8. The `run` command | `handlers/run_flow/`: `account_step.rs` (1+1), `command.rs` (1+1), `context.rs` (35+2), `finalize.rs` (17+13), `order_step.rs` (1+1), `preauth.rs` (19+8), `preflight.rs` (1+1), `renewal.rs` (13+6); `authorize/`: `dispatch.rs` (8+1), `phased_dns.rs` (16+8), `provisioners.rs` (8+5), `sequential.rs` (3+3) |

For each file:
1. Run `python3 lint-migration/lint.py docs src/<file>`. It lists the lines to document.
2. **Read the code of each item, and of the functions it calls, before you write.** The lint only sees that text exists. A wrong comment is worse than none.
3. Write the comments. Run the command again until it prints `0 left in src/<file>`. If it says `CODE CHANGED`, undo that change.

When the files of a group are done:

```sh
cargo fmt
git commit -qam 'docs: document <group>'
```

Functions that exist only on Windows or macOS are already documented by the patches, because the helper cannot see them on Linux.

**How to write them**

- One sentence that says what the item is for, not what its name already says. End it with a full stop.
- Put the first sentence in a paragraph of its own, under 200 characters. Details follow after an empty `///` line.
- Put names of code, options and files in backticks: `` `--dns-hook` ``.
- For a value that has a unit or a special case, say so: seconds or days, what `None` means, which RFC section defines it.
- `# Errors` names **the conditions**, not "Returns an error if it fails". If the function only passes on the error of another, say which step fails. If it can never fail, write `Never fails.` and the reason.
- Put comments above attributes such as `#[cfg(...)]` and `#[expect(...)]`, and keep existing `// cancel-safe:` lines directly above the function.
- Never copy text from a certificate authority, a token or a key into an example.

Example, from `src/jws.rs`-style code:

```rust
// WRONG: repeats the name, and tells the reader nothing about the error
/// Load key.
///
/// # Errors
///
/// Returns an error if loading fails.

// RIGHT
/// Reads the account key from a PKCS#8 PEM file, decrypting it if necessary.
///
/// # Errors
///
/// Fails if the file cannot be read, is encrypted and `password` is `None` or
/// wrong, or holds a key type that ACME accounts cannot use.
```

**`--help` must stay the same.** `clap` prints `///` comments from `cli.rs` as help text. In that file only three items need text: the field `command` and the enum `Commands` of `cli.rs`, and the errors of `parse_secret_string`. `check` in Task 10 compares the help. If it changed, undo the comment that caused it, stop and report.

## Task 10: finish

**Step 1: check everything.**

```sh
python3 lint-migration/lint.py check
```

**Expected:** `283 tests passed, 0 temporary exceptions left`, `ALL CHECKS PASSED`.

**Step 2: run the integration tests** on both TLS builds. They need Podman and take several minutes.

```sh
chmod +x tests/test.sh
for build in "" "--no-default-features --features tls-ring"; do
  cargo build --quiet --locked --release $build && bash tests/test-podman.sh --no-build 2>&1 | grep -aE 'FAIL|Passed:|Failed:'
done
```

**Expected:** `Passed: 142` and `Failed: 0` for each build, and no `FAIL` line.

**Step 3: remove the migration.** The rules for agents now state that the profile is complete, `PQC-PLAN.md` loses its own guideline check, and the helper files go.

```sh
cat > .git/finish.py <<'FINISH'
import re
def edit(path, pairs):
    text = open(path).read()
    for pattern, new in pairs:
        text, count = re.subn(pattern, lambda _: new, text, flags=re.S | re.M)
        if count != 1: raise SystemExit(f"{path}: {count} matches for {pattern[:50]}")
    open(path, "w").write(text)
edit("AGENTS.md", [(r"^- The lint profile in `Cargo\.toml` is still weaker.*?\n(?=\n|- |\Z)",
    "- `Cargo.toml` and `clippy.toml` hold the complete lint profile of the guidelines. Never weaken it, and never add an exception there.\n"
    "- Rust is pinned to one version in CI and in `Containerfile`. To move to a new one, update all pins together and run the completeness check from the guidelines.\n")])
edit("PQC-PLAN.md", [
    (r"^- The guidelines' lint profile is stricter than.*?\n(?=- )",
     "- `Cargo.toml` holds the complete lint profile of the guidelines. Do not change the lint tables. Use `#[expect(lint, reason = \"...\")]` on the narrowest item, never `#[allow]`.\n"),
    (r"^bash \.git/guide-check\.sh .*?\n", "cargo clippy --release -- -D warnings\n"),
    (r"^\*\*Guideline check\.\*\*.*?(?=^## 1\. Decisions)", "")])
FINISH
python3 .git/finish.py && git rm -rq lint-migration LINT-MIGRATION.md
git diff HEAD --stat | tail -n 1
git add AGENTS.md PQC-PLAN.md && git commit -qm 'docs: the lint migration is complete'
git tag -d lint-migration-start
cargo clippy --locked --all-targets --all-features -- -D warnings && git status --short
```

**Expected:** no error, clippy ends with `Finished`, and `git status` prints nothing.

**Step 4: report.** List the commits, every rerun of a flaky test, and every place in Task 9 where the code did not do what its name or its existing comment says. Do not fix those.

## For the maintainer

- **Review** `03-judgement.patch` and the documentation. The other commits are mechanical: `git show --color-moved=dimmed-zebra` helps with the layout.
- **One pull request at a time.** Merge each before opening the next, and do not merge other code in between: the patches need exactly this code. CI builds on Windows and ARM for the first time with this profile in pull request 1.
- **Documentation is the weak point.** The tools prove that only comments changed, not that the comments are true. Compare a sample of the `# Errors` sections with the code.
- **After this, a new Rust version is a deliberate step.** Update the pinned version in the workflows and in `Containerfile`, then run the completeness check from the guidelines, because new releases add lints. The MIPS build has its own pinned nightly.
- **A new duplicate dependency fails CI.** Align the versions, or add the crate with a reason to `clippy.toml` and `deny.toml`.
- **`PQC-PLAN.md` names some files by their old place.** `src/handlers/run_flow/mod.rs`, for example, is now `src/handlers/run_flow.rs`. Phase task files written after the migration should use the new places.

**Tested:** all scripts and patches in a fresh clone, 283 unit tests on both TLS builds, the integration suite (142 tests) on both, clippy for Windows and macOS (cross-checked from Linux), and the pinned MIPS nightly. For the end state, stand-in documentation was used, so the texts of Task 9 are not tested. **Not tested:** running on Windows, macOS or MIPS, and the changed CI workflows on GitHub.
