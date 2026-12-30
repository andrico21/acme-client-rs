//! Full end-to-end issuance/renewal flow (the 'run' subcommand).
//!
//! This is the largest handler — it orchestrates account lookup, ARI-driven
//! renewal decisions, order placement, challenge fulfillment (HTTP-01,
//! DNS-01, DNS-PERSIST-01, TLS-ALPN-01), CSR generation, finalization,
//! and post-issuance hook invocation.
//!
//! `cmd_run` is a thin dispatcher: preflight → context build → renewal
//! check and lock → account → optional preauth → order → authorize → finalize.
//! Each phase lives in a sibling module and borrows the shared `RunContext`.

mod account_step;
mod authorize;
mod claim;
mod command;
mod context;
mod deadline;
mod finalize;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod interrupted_run_tests;
#[cfg(test)]
#[cfg(unix)]
mod issuance_error_tests;
mod key_backup;
mod key_file;
#[cfg(test)]
mod key_safety_tests;
mod order_step;
#[cfg(test)]
#[cfg(unix)]
mod parallel_run_tests;
mod poll_delay;
mod preauth;
mod preflight;
mod renewal;
mod run_lock;
mod save;

pub(crate) use command::cmd_run;
use context::RunContext;
use poll_delay::next_poll_delay;
pub(crate) use run_lock::acquire as lock_key_file;
