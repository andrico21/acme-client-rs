//! Per-domain authorization phase.
//!
//! Drives every authorization on the order to `valid`. Two sub-paths:
//!
//! - **Phased DNS** (used when `--dns-hook` is set with dns-01 / dns-persist-01):
//!   provision all TXT records first, run propagation checks concurrently, then
//!   respond to challenges serially.
//! - **Sequential** (HTTP-01, TLS-ALPN-01, manual DNS): provision + validate
//!   one identifier at a time.

mod dispatch;
mod phased_dns;
mod provisioners;
mod sequential;

use dispatch::DnsPending;
pub(super) use dispatch::authorize;
