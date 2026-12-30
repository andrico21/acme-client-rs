//! Subcommand handler implementations.
//!
//! Each `cmd_*` function corresponds to one variant of [`crate::cli::Commands`]
//! and is invoked by the dispatch logic in `main::run`. Handlers are grouped
//! into thematic submodules:
//!
//!   - [`account`]   account-key + ACME account lifecycle
//!   - [`cert`]      post-issuance cert operations (revoke, renewal-info)
//!   - [`challenge`] challenge-helper subcommands (serve, show, pre-authorize)
//!   - [`config`]    config-file generation and inspection
//!   - [`order`]     order placement, authorization, and finalization
//!   - [`run_flow`]      the full end-to-end issuance/renewal flow
//!
//! Helpers used by more than one submodule (DNS TXT propagation check, EAB
//! parsing, hook invocation, the DNS-01 cleanup hook entry-point, wildcard
//! compatibility check, and the RFC 8555 §7.5.1 challenge-terminality check)
//! live in `common` and `hooks`; this file makes them visible to siblings.

pub(crate) mod account;
pub(crate) mod cert;
pub(crate) mod challenge;
pub(crate) mod config;
pub(crate) mod order;
pub(crate) mod run_flow;

// Re-export every cmd_* so main.rs can keep `use crate::handlers::*;`.
pub(crate) use account::{cmd_account, cmd_deactivate, cmd_generate_key, cmd_key_rollover};
pub(crate) use cert::{cmd_renewal_info, cmd_revoke};
pub(crate) use challenge::{
    cmd_pre_authorize, cmd_serve_http01, cmd_show_dns_persist01, cmd_show_dns01,
};
pub(crate) use config::{cmd_generate_config, cmd_show_config};
pub(crate) use order::{
    cmd_download_cert, cmd_finalize, cmd_get_authz, cmd_list_profiles, cmd_order, cmd_poll_order,
    cmd_respond_challenge,
};
pub(crate) use run_flow::cmd_run;

// ── Hook helpers ────────────────────────────────────────────────────────────

mod common;
pub(crate) mod hooks;

use common::{
    advertised_profile_names, check_wildcard_compatible, dns_txt_check, emit_result,
    is_challenge_failed, parse_eab, wait_for_enter,
};
pub(super) use hooks::{
    run_dns_hook_cleanup_logged, run_dns_hook_cleanup_silent, run_dns_hook_create, run_hook,
};
