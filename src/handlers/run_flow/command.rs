//! The `run` command: every phase in order.

use crate::cleanup::CleanupRegistry;
use crate::cli::{Cli, RunArgs};
use crate::fs_secure;
use crate::types::ChallengeType;
use anyhow::Result;

use super::super::check_wildcard_compatible;
use super::{
    RunContext, account_step, authorize, finalize, order_step, preauth, preflight, renewal,
};

/// Runs the `run` flow: challenge-type parsing and wildcard check, preflight,
/// renewal decision, output-path check, account, optional pre-authorization,
/// order placement, authorization, and finalize.
///
/// Returns `Ok(())` without issuing when the renewal check decides `Skip`.
///
/// # Errors
///
/// Fails if the challenge type is unknown, a wildcard is paired with a
/// non-DNS challenge, preflight fails (unsafe output or challenge path,
/// rejected hook, existing `--key-output` with no certificate and neither
/// `--reuse-key` nor `--force`, or failed account-key auto-generation), an
/// input domain is not a valid identifier, the ARI client build in
/// `renewal::check` fails, the output-path check fails, or the account,
/// pre-authorization, order, authorization, or finalize step fails.
///
/// # Panics
///
/// Panics if the OS random source fails while selecting an ARI renewal instant
/// in `renewal::check` (`--ari` set, existing certificate parses, and the
/// suggested window is valid).
// NOT cancel-safe: top-level end-to-end flow. Inherits NOT-cancel-safe
// contract from authorize, finalize, and hook calls. Rollback of challenge
// files, DNS records and the server task runs on the explicit error branches,
// on SIGINT via the cleanup registry, and on the top-level error path in
// `main`; there is no `Drop` impl. An issued certificate (if finalize
// completed) is still lost.
pub(crate) async fn cmd_run(
    cli: &Cli,
    args: &RunArgs,
    cleanup_registry: &CleanupRegistry,
) -> Result<()> {
    let challenge_type = ChallengeType::parse_strict(&args.challenge_type)?;
    // Wildcard / challenge-type compatibility runs BEFORE preflight so that
    // wildcard rejection happens before any side effect (account-key gen).
    check_wildcard_compatible(&args.domains, &challenge_type)?;

    preflight::run(cli, args).await?;

    let mut ctx = RunContext::build(cli, args, challenge_type, cleanup_registry)?;
    ctx.replacing_existing = fs_secure::path_exists(ctx.cert_output).await;

    match renewal::check(&mut ctx).await? {
        renewal::RenewalDecision::Skip => return Ok(()),
        renewal::RenewalDecision::Reissue | renewal::RenewalDecision::Renew => {}
    }

    finalize::check_outputs(&ctx).await?;

    let mut client = account_step::create_or_lookup(&mut ctx).await?;

    if ctx.pre_authorize {
        preauth::preauthorize(&ctx, &mut client).await?;
    }

    let (order, order_url) = order_step::place(&mut ctx, &mut client).await?;

    authorize::authorize(&ctx, &mut client, &order).await?;

    finalize::finalize(&mut ctx, &mut client, order, &order_url).await?;

    Ok(())
}
