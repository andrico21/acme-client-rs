# Project conventions for AI agents

## Git tags
- **Tag format: bare semver, NO `v` prefix.** Example: `2.1.0`, not `v2.1.0`.
- Existing `v*` tags are legacy; new tags MUST omit the prefix.
- Always use annotated tags (`git tag -a <version> -m "..."`).

## Release flow
- Bump `Cargo.toml` version first, commit, push, then tag.
- Push tags explicitly: `git push origin <version>`.

## Rust code
- Before you write or review Rust code, read the guidelines that `RUST_GUIDELINES.md` points to (https://github.com/andrico21/rust-guidelines): the core, then the two overlays it names.
- New code follows them even where older code here does not. Do not add `#[allow]`; use `#[expect(lint, reason = "...")]` on the narrowest item.
- `Cargo.toml` and `clippy.toml` hold the complete lint profile of the guidelines. Never weaken it, and never add an exception there.
- Rust is pinned to one version in CI and in `Containerfile`. To move to a new one, update all pins together and run the completeness check from the guidelines.
