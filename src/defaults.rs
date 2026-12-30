//! Single source of truth for built-in default values.
//!
//! Every default literal referenced by clap `#[arg(default_value*)]` in
//! [`crate::cli`] and by `show-config` rendering (`unwrap_or(...)`) in
//! [`crate::handlers::config`] lives here. A drift-detection unit test in
//! [`crate::cli`] asserts each clap default matches the const it references.
//!
//! Strings are `&'static str` so they satisfy clap derive's `default_value`
//! attribute requirement.

pub(crate) mod global;

pub(crate) mod run;

/// Internal polling intervals.
///
/// NOT user-configurable — these tune how often
/// the client wakes up to re-check long-running async operations. Centralized
/// here so a future "tune the cadence" change touches one place, not eight.
pub(crate) mod polling;

/// User-script hook execution bounds.
pub(crate) mod hooks;
