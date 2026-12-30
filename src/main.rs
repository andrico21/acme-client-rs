//! ACME client (RFC 8555) with ARI renewal (RFC 9773), IP identifiers
//! (RFC 8738), and the DNS-PERSIST-01 / profiles drafts. Single hardened
//! binary; see README.md for the full security posture.
#![forbid(unsafe_code)]

extern crate alloc;

use std::io;
use std::process;
use tokio::signal;
use tokio::task;
/// Loading the account key from a PKCS#8 PEM file and resolving its password.
mod account_key;
/// Reading certificate expiry and SAN identifiers from PEM files.
mod cert_info;
mod challenge;
mod cleanup;
mod cli;
mod cli_config;
mod client;
/// Deserialization and template generation for `acme-client-rs.toml`.
mod config;
/// CSR and key-pair generation, loading, and private-key encryption.
mod csr;
mod defaults;
mod dns_check;
mod fs_secure;
mod handlers;
mod hook_check;
mod jws;
#[macro_use]
mod output;
mod path_guard;
mod run_dispatch;
mod sanitize;
#[cfg(test)]
mod test_support;
mod types;

use anyhow::{Context as _, Result};
use clap::{CommandFactory as _, FromArgMatches as _};
use tracing::{error, info};

use crate::account_key::{load_account_key_with_password, resolve_account_key_password};
use crate::cli::{Cli, Commands};
use crate::cli_config::{apply_config, load_config};
use crate::client::AcmeClient;
use crate::handlers::{cmd_run, cmd_show_config};

// ── Entry point ─────────────────────────────────────────────────────────────

/// Runs the CLI: loads and merges configuration (except for `generate-config`),
/// installs signal handling, and dispatches to the selected command.
///
/// # Panics
///
/// Panics if the Tokio runtime cannot be built or the global tracing subscriber
/// cannot be installed.
// NOT cancel-safe: tokio entry point. Spawns the full dispatcher; abort
// during run() inherits the per-command NOT-cancel-safe contracts.
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Keep the parsed `ArgMatches` alive: `apply_config` (cli_config.rs) and
    // `show-config` need `matches.value_source(...)` to distinguish CLI / env /
    // default provenance. Collapsing this to `Cli::parse()` would discard that
    // source metadata and silently break config-mode precedence.
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());

    // Load config (skip for generate-config)
    let (loaded_config, config_mode) = if matches!(cli.command, Commands::GenerateConfig) {
        (None, false)
    } else {
        match load_config(&cli).await {
            Ok(pair) => pair,
            Err(err) => {
                error!("{err:#}");
                process::exit(1);
            }
        }
    };

    if let Some(config) = &loaded_config {
        if let Err(err) = apply_config(&mut cli, &matches, config, config_mode) {
            error!("{err:#}");
            process::exit(1);
        }
    } else if config_mode {
        // config_mode was requested but the env/cli pointed nowhere — should not happen
        // (load_config already errors), but guard anyway.
    } else {
        // No config file: CLI > env > defaults — clap already handled this.
        // Just warn if the default config file exists in CWD.
        if !matches!(cli.command, Commands::GenerateConfig)
            && config::Config::default_exists().await
        {
            info!(
                "Found {} in current directory but no --config or ACME_CONFIG was specified. \
                 Use --config {} or set ACME_CONFIG to load it.",
                config::DEFAULT_CONFIG_FILE,
                config::DEFAULT_CONFIG_FILE,
            );
        }
    }

    output::set_silent(cli.silent);

    // Captured before `run` consumes `cli`, and after `apply_config` has
    // merged `[global] unsafe_hooks` — capturing earlier would read the
    // pre-merge value, so a config file setting `unsafe_hooks = true` would
    // silently NOT apply to the cleanup-drain revalidation below. `bool` is
    // `Copy`, so the `async move` SIGINT closure below captures its own copy.
    let unsafe_hooks = cli.unsafe_hooks;

    let cleanup_registry = cleanup::CleanupRegistry::new();
    let sigint_registry = cleanup_registry.clone();
    drop(tokio::spawn(async move {
        if signal::ctrl_c().await.is_ok() {
            let pending = sigint_registry.pending_count();
            if pending > 0 {
                error!(
                    "Interrupted \u{2014} rolling back {pending} pending challenge action(s), \
                     up to {}s each. Press Ctrl-C again to abort immediately.",
                    defaults::hooks::HOOK_TIMEOUT.as_secs()
                );
            } else {
                error!("Interrupted \u{2014} nothing to clean up, exiting.");
            }
            sigint_registry.run_all_sync(unsafe_hooks);
            process::exit(130);
        }
    }));

    // Captured before `run` consumes `cli`: only these two modes promise the
    // caller a payload on stdout. Text-mode output is deliberately excluded —
    // `acme-client-rs … | head` is the ergonomic case the broken-pipe policy
    // exists to serve.
    let stdout_carries_result = cli.output_format == cli::OutputFormat::Json
        || matches!(&cli.command, Commands::Run(args) if args.print_cert);

    match run(
        cli,
        loaded_config.as_ref(),
        &matches,
        config_mode,
        &cleanup_registry,
    )
    .await
    {
        Err(err) => {
            error!("{err:#}");
            // The SIGINT watcher is not the only path that must roll back
            // in-flight challenge state: an ordinary error return reaches
            // here with TXT records published and token files on disk.
            // Drained on the blocking pool \u{2014} it shells out to cleanup hooks and
            // would otherwise stall a runtime worker for the hook timeout.
            let drain = cleanup_registry.clone();
            if let Err(join_err) =
                task::spawn_blocking(move || drain.run_all_sync(unsafe_hooks)).await
            {
                error!("challenge cleanup did not run to completion: {join_err}");
            }
            process::exit(1);
        }
        // Succeeded, but the caller never received a result it explicitly
        // asked for. Reporting 0 here would be silent data loss in a pipeline.
        Ok(()) if output::stdout_dead() && stdout_carries_result => {
            error!("stdout closed before the result could be written");
            process::exit(1);
        }
        Ok(()) => {}
    }
}

/// Dispatches the parsed CLI to the handler for the selected subcommand.
///
/// # Errors
///
/// Fails if `run` is selected with no domains, or when the selected handler
/// (`cmd_show_config`, `cmd_run`, or `run_dispatch::handle_simple_command`)
/// returns an error.
// NOT cancel-safe: dispatcher to every cmd_*; inherits per-command contract.
async fn run(
    cli: Cli,
    loaded_config: Option<&config::Config>,
    matches: &clap::ArgMatches,
    config_mode: bool,
    cleanup_registry: &cleanup::CleanupRegistry,
) -> Result<()> {
    match &cli.command {
        Commands::ShowConfig {
            verbose,
            show_secrets,
        } => cmd_show_config(
            &cli,
            loaded_config,
            matches,
            *verbose,
            *show_secrets,
            config_mode,
        ),
        Commands::Run(args) => {
            anyhow::ensure!(
                !args.domains.is_empty(),
                "at least one domain is required (pass on CLI or set [run].domains in config)"
            );
            cmd_run(&cli, args.as_ref(), cleanup_registry).await
        }
        command @ (Commands::GenerateConfig
        | Commands::GenerateKey {
            algorithm: _,
            force: _,
        }
        | Commands::Account {
            contact: _,
            agree_tos: _,
            eab_kid: _,
            eab_hmac_key: _,
        }
        | Commands::Order {
            domains: _,
            profile: _,
        }
        | Commands::GetAuthz { url: _ }
        | Commands::RespondChallenge { url: _ }
        | Commands::ServeHttp01 {
            token: _,
            port: _,
            challenge_dir: _,
        }
        | Commands::ShowDns01 {
            domain: _,
            token: _,
        }
        | Commands::ShowDnsPersist01 {
            domain: _,
            issuer_domain_name: _,
            persist_policy: _,
            persist_until: _,
            agree_tos: _,
        }
        | Commands::Finalize {
            finalize_url: _,
            cert_key_algorithm: _,
            key_output: _,
            key_password: _,
            key_password_file: _,
            force: _,
            domains: _,
        }
        | Commands::PollOrder { url: _ }
        | Commands::DownloadCert { url: _, output: _ }
        | Commands::DeactivateAccount
        | Commands::KeyRollover {
            new_key: _,
            new_key_password: _,
            new_key_password_file: _,
            agree_tos: _,
        }
        | Commands::RevokeCert {
            cert_path: _,
            reason: _,
            agree_tos: _,
        }
        | Commands::RenewalInfo { cert_path: _ }
        | Commands::ListProfiles
        | Commands::PreAuthorize {
            domain: _,
            challenge_type: _,
            agree_tos: _,
        }) => run_dispatch::handle_simple_command(&cli, command).await,
    }
}

/// Validates the directory and account URLs, loads the account key, and builds
/// an ACME client by fetching the directory.
///
/// # Errors
///
/// Fails if the directory URL is invalid or rejected by URL policy, the password
/// file cannot be read, the account key cannot be read, parsed, or decrypted,
/// the HTTP client cannot be built, the directory cannot be fetched (including
/// a non-success HTTP status) or parsed, the directory advertises an invalid
/// endpoint URL, or `--account-url` is not a valid URL or is rejected by policy.
// cancel-safe: reads account key from disk + constructs AcmeClient. Drop
// leaves no external state — the directory has not yet been fetched.
pub(crate) async fn build_client(cli: &Cli) -> Result<AcmeClient> {
    let (tls, net) = client::policies_from_cli_flags(client::NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_directory_url(&cli.directory, tls, net)?;
    let pw = resolve_account_key_password(
        cli.account_key_password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret),
        cli.account_key_password_file.as_deref(),
    )
    .await?;
    let key = load_account_key_with_password(
        &cli.account_key,
        pw.as_ref().map(secrecy::ExposeSecret::expose_secret),
    )
    .await?;
    if cli.insecure {
        tracing::warn!("TLS certificate verification is disabled (--insecure)");
    }
    let mut client = AcmeClient::new(&cli.directory, key, tls, cli.connect_timeout, net).await?;
    if let Some(url) = &cli.account_url {
        client::validate_acme_url(url, tls, net)?;
        let parsed: url::Url = url.parse().context("--account-url is not a valid URL")?;
        client.set_account_url(parsed);
    }
    Ok(client)
}
