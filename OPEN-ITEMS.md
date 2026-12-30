# Open items

Known problems and planned work after 2.5.5. The post-quantum work has its own plan in [`PQC-PLAN.md`](PQC-PLAN.md).

**[ran]** means the behaviour was reproduced with the program, **[read]** that it was only found in the code. Reproduce a [read] item with a failing test before changing anything.

## Next release, in this order

1. **Retry a failed certificate download.** [ran] `run` keeps the new key and shows how to finish by hand, but one HTTP 503 is enough to need a person. Retry the download, and a status poll that fails, a few times within the existing time limit (`poll_until_issued` and `download_certificate` in `src/handlers/run_flow/finalize.rs`).
2. **Clean up on SIGTERM.** [ran] Only Ctrl-C is handled, so `docker stop` and systemd leave TXT records behind without a warning. Use the same cleanup registry. The new key must stay once the CSR was sent; `NewKey::protect` already takes care of that.
3. **Two Ctrl-C cases.** [ran] Ctrl-C while an `--on-challenge-ready` hook runs, or during the cleanup of a failed run, can end the program before the cleanup is finished. One path should do the cleanup and the other wait for it.
4. **Runs that the lock does not keep apart.** The lock file is named after the path as typed.
   - A `--key-output` that is a symlink and its target get different locks. [ran] Use `path_guard::real_path` for the lock and the backup. For hard links in two folders, compare the key file with the key of the CSR again before saving.
   - Two runs with the same `--cert-output` but different key files share no lock, and `download-cert` takes none. [read]
5. **Say when the lock is off.** [ran] If the lock file cannot be opened, for example because an earlier run as root created it, the run continues without a lock and without a warning. It must still continue, but warn.
6. **Restore the old key on a full disk without hard links.** [ran] The repair fails and changes nothing. Renaming both files would work, but then the key path is missing for a moment. **Needs a maintainer decision.**

Items 2 to 5 also change limits that `CHANGELOG.md` and the READMEs describe.

## Then: prompts in JSON mode

With `--output-format json`, manual challenges print their instructions and "Press Enter" to stdout, so stdout is not valid JSON. [ran]

**Decided:** in JSON mode, prompts go to stderr. Text mode does not change, the client still waits for Enter, and `--silent` still hides both. This affects `run` with dns-01, dns-persist-01 and tls-alpn-01, and `serve-http-01 --challenge-dir`.

**Deferred:** what to do if stdin is closed, as in cron or CI. "Press Enter" does not wait then:

| Case | Today |
|---|---|
| `serve-http-01 --challenge-dir` | Deletes the challenge file at once and exits with 0 [ran] |
| dns-01 or tls-alpn-01 without `--on-challenge-ready` | Asks the CA to validate at once, which cannot work |
| dns-01 with `--on-challenge-ready` | Works, because the hook gets the value [ran] |
| dns-persist-01 | Can work, because the record stays valid between runs [read] |

An error for every closed stdin would break the last two.

## Not scheduled

**Saving files**
- If the CA sends a certificate for another key, the shown recovery commands save a pair that does not match. The first line of the message gives the reason. [read]
- A run that is killed can leave up to two `.acme-tmp.` files, and one may hold the new private key (mode 0600). Repeated kills during a restore can leave several `.acme-replaced.` copies of one key. Nothing deletes these files later. [ran]
- Where hard links do not work, the key path is missing between the backup of the old key and the saving of the new one. The next run repairs that. [ran]
- `finalize --force` and `generate-key --force` make no backup of the key they replace. [read]
- Two first runs at the same time with `--generate-account-key-if-missing` can overwrite each other's account key. [read]
- A certificate file mounted on its own filesystem is not checked for free space before ordering. [read]
- `--reuse-key` with a key file that can be read but whose mode cannot be changed loses the certificate. [ran]
- `--cert-output /dev/stdout` is accepted if stdout is redirected to a file. [ran]

**Keys and accounts**
- `--reuse-key` refuses the account key file and links to it, but not a copy. Compare the public keys. [read]
- `--reuse-key` with the account key is refused only when a renewal is due, unless it is also `--key-output`. [read]
- With `--ari`, a renewal after a change of account fails with `unauthorized` on every run. Order again without `replaces`, as for `alreadyReplaced`. [read]
- `run` could look up an existing account before it asks for EAB. Whether commercial CAs answer such a lookup is not known. [read]
- If the CA requires EAB, the advice to pass `--agree-tos` for an unknown account leads in a circle. [read]

**DNS hooks**
- If a create hook fails after it made the record, the record is neither removed nor mentioned. [read]
- With dns-persist-01, a wildcard and its base domain run the hook twice for one record. [read]
- The warning about a skipped cleanup hook does not show the TXT value. [read]

**Documents**
- The Cloudflare sample hook in all three READMEs ignores API errors: `curl -s` without `--fail`. [read]
- `README.md` and `README.RUS.md` say that `--new-key-password` encrypts the new key. It only decrypts it. [read]
- The README note on EAB says that other commands only need the account key. Several also need `--account-url`. [read]
- `PARAMETER-FLOW.md` draws `finalize` wrongly: the command does not poll or download, and it writes the key before it sends the CSR. [read]
- `TESTING.md` stops at TC-85. The later tests in `tests/test.sh` are missing. [read]

**Windows**
- Messages can show resolved paths (`\\?\C:\...`) and suggest `mv` and `cp`. [ran]

**Tests**
- TC-90 fails against a real CA and should be skipped there. [read]
- `tests/test.sh` leaves servers on ports 5099 and 8888 running, and a second run on the same machine talks to them. [ran]
- `symlinked_hook_walks_the_resolved_ancestor_not_the_link_parent` fails if the folder for temporary files is reached through a symlink. [ran]

## Never tested

- A real MIPS device. Both MIPS builds were run with qemu-user only.
- The test suite on macOS. CI only builds for it.
- A certificate for an IP address alone from Let's Encrypt.
