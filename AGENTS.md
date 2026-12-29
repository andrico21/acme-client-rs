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
- The lint profile in `Cargo.toml` is still weaker than the one in the guidelines. Migrating it is a separate task.
