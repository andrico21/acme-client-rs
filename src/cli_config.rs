//! Resolve effective configuration by merging CLI flags, environment
//! variables, the optional TOML config file, and built-in defaults.
//!
//! Public surface:
//! - [`load_config`]  Read the file if `--config` / `ACME_CONFIG` is set.
//! - [`apply_config`] Mutate a parsed [`Cli`] in place to inject the
//!   resolved values, honoring precedence rules.
//!
//! Precedence (highest → lowest) when a config file IS loaded
//! ("config mode"):
//!
//! 1. CLI flag
//! 2. Config file
//! 3. Built-in default
//!
//! (Environment variables are ignored in config mode for most fields,
//! except for secret-bearing vars such as `ACME_ACCOUNT_KEY_PASSWORD` /
//! `ACME_EAB_HMAC_KEY`. Safety toggles like `ACME_INSECURE` are
//! fail-closed in config mode: env is dropped, config or default(false) wins.)
//!
//! Precedence WITHOUT a config file (legacy mode):
//!
//! 1. CLI flag
//! 2. Environment variable
//! 3. Built-in default

use crate::defaults::global;
use crate::jws::KeyAlgorithm;
use crate::types::ChallengeType;
use clap::parser::ValueSource;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use tracing::info;

use crate::cli::{CertKeyAlgorithm, Cli, Commands, OutputFormat, RunArgs};
use crate::dns_check::DnsCheckMode;
use crate::{config, fs_secure};

/// Load config file if requested. Returns `(config, config_mode)`.
///
/// `config_mode = true` means the user explicitly asked for a config file
/// (via `--config` CLI flag or `ACME_CONFIG` env var) and env vars should be
/// ignored for most fields.
///
/// # Errors
///
/// Fails if the config file cannot be read, or is not valid TOML for the
/// config schema (unknown fields are rejected).
// cancel-safe: reads the config file and emits a permissions advisory; mutates
// no external state.
pub(crate) async fn load_config(cli: &Cli) -> Result<(Option<config::Config>, bool)> {
    if let Some(path) = &cli.config {
        fs_secure::warn_if_world_readable_async(path, "config").await;
        Ok((Some(config::Config::load(path).await?), true))
    } else {
        Ok((None, false))
    }
}

/// Merges the loaded config file into `cli`, preserving explicit CLI flags.
///
/// Applies the `[global]` and `[run]` sections, resets an env-sourced
/// `--profile` on `order`, and merges `[account]`; `config_mode` controls
/// whether env-sourced values are reset.
///
/// # Errors
///
/// Fails if the config file holds an invalid `output_format`,
/// `dns_check_mode`, `challenge_type`, `cert_key_algorithm`, or
/// `account_key_algorithm`.
pub(crate) fn apply_config(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    config: &config::Config,
    config_mode: bool,
) -> Result<()> {
    apply_global(cli, matches, &config.global, config_mode)?;
    apply_run(cli, matches, &config.run, config_mode)?;
    apply_order(cli, matches, config_mode);
    apply_account(cli, &config.account);
    Ok(())
}

/// Returns true when the config-file value should replace the current Cli
/// value: in both modes, config overrides env and default, and CLI always wins.
const fn should_apply_config(source: Option<ValueSource>) -> bool {
    !matches!(source, Some(ValueSource::CommandLine))
}

/// Resolve one field in the CLI ⇄ config ⇄ env merge. Returns `Some(new)` to
/// assign, or `None` to leave the current value untouched.
///
/// Precedence: an explicit CLI flag always wins (→ leave); otherwise a config
/// value wins; otherwise, in config mode, an env-sourced value is reset to the
/// secure built-in `default` — env must NOT survive config mode. The last rule
/// is the H1 fail-open fix for the security toggles.
fn config_or_env_reset<T>(
    source: Option<ValueSource>,
    config_value: Option<T>,
    config_mode: bool,
    default: T,
) -> Option<T> {
    if matches!(source, Some(ValueSource::CommandLine)) {
        return None;
    }
    if let Some(value) = config_value {
        return Some(value);
    }
    if config_mode && source == Some(ValueSource::EnvVariable) {
        return Some(default);
    }
    None
}

/// Merges the `[global]` config section into `cli`.
///
/// In `config_mode`, also logs every global env var that is being ignored.
///
/// # Errors
///
/// Fails if the config file has an invalid `output_format` or `dns_check_mode`.
fn apply_global(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    cfg: &config::GlobalConfig,
    config_mode: bool,
) -> Result<()> {
    if config_mode {
        apply_global_log_ignored_envs(matches);
    }
    apply_global_identity(cli, matches, cfg, config_mode)?;
    apply_global_safety_and_timeouts(cli, matches, cfg, config_mode);
    apply_global_dns(cli, matches, cfg, config_mode)?;
    Ok(())
}

/// Reports every global env var that a loaded config file causes us to ignore.
fn apply_global_log_ignored_envs(matches: &clap::ArgMatches) {
    for (id, env_name) in [
        ("directory", "ACME_DIRECTORY_URL"),
        ("account_key", "ACME_ACCOUNT_KEY_FILE"),
        ("account_url", "ACME_ACCOUNT_URL"),
        ("output_format", "ACME_OUTPUT_FORMAT"),
        ("insecure", "ACME_INSECURE"),
        ("connect_timeout", "ACME_CONNECT_TIMEOUT"),
        ("allow_private_network", "ACME_ALLOW_PRIVATE_NETWORK"),
        ("unsafe_hooks", "ACME_UNSAFE_HOOKS"),
        ("dns_check_mode", "ACME_DNS_CHECK_MODE"),
        ("dns_check_dnssec", "ACME_DNS_CHECK_DNSSEC"),
    ] {
        if matches.value_source(id) == Some(ValueSource::EnvVariable) {
            tracing::debug!(
                "Config file mode: ignoring {env_name} env var (use --config values or pass --{} on CLI)",
                id.replace('_', "-"),
            );
        }
    }
}

/// Merges identity and output settings from `[global]` into `cli`.
///
/// Covers `directory`, `account_key`, `account_url`, and `output_format`.
///
/// # Errors
///
/// Fails if the config file's `output_format` is neither `text` nor `json`.
fn apply_global_identity(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    cfg: &config::GlobalConfig,
    config_mode: bool,
) -> Result<()> {
    if should_apply_config(matches.value_source("directory")) {
        if let Some(value) = &cfg.directory {
            cli.directory.clone_from(value);
        } else if config_mode && matches.value_source("directory") == Some(ValueSource::EnvVariable)
        {
            global::DIRECTORY_URL.clone_into(&mut cli.directory);
        } else {
            // Keep the value from the command line, or the default.
        }
    }

    if should_apply_config(matches.value_source("account_key")) {
        if let Some(value) = &cfg.account_key {
            cli.account_key.clone_from(value);
        } else if config_mode
            && matches.value_source("account_key") == Some(ValueSource::EnvVariable)
        {
            cli.account_key = PathBuf::from(global::ACCOUNT_KEY_FILE);
        } else {
            // Keep the value from the command line, or the default.
        }
    }

    if should_apply_config(matches.value_source("account_url")) {
        if let Some(value) = &cfg.account_url {
            cli.account_url = Some(value.clone());
        } else if config_mode
            && matches.value_source("account_url") == Some(ValueSource::EnvVariable)
        {
            cli.account_url = None;
        } else {
            // Keep the value from the command line, or the default.
        }
    } else if cli.account_url.is_none() {
        cli.account_url.clone_from(&cfg.account_url);
    } else {
        // Keep the value from the command line.
    }

    if should_apply_config(matches.value_source("output_format")) {
        if let Some(value) = &cfg.output_format {
            cli.output_format = parse_output_format(value)?;
        } else if config_mode
            && matches.value_source("output_format") == Some(ValueSource::EnvVariable)
        {
            cli.output_format = OutputFormat::Text;
        } else {
            // Keep the value from the command line, or the default.
        }
    }

    Ok(())
}

/// Merges security toggles and `connect_timeout` from `[global]` into `cli`.
///
/// `insecure`, `allow_private_network`, and `unsafe_hooks` reset to `false`
/// in config mode when only the env var supplied them; `connect_timeout`
/// resets to the built-in default (15 seconds) in the same situation.
fn apply_global_safety_and_timeouts(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    cfg: &config::GlobalConfig,
    config_mode: bool,
) {
    // Global: insecure — fail-closed in config mode (H1/E2). When a config
    // file is loaded, env `ACME_INSECURE` is dropped so it cannot silently
    // disable TLS verification. Explicit `--insecure` on the CLI always wins,
    // and an explicit `insecure = true` in the config file is honored.
    if let Some(value) = config_or_env_reset(
        matches.value_source("insecure"),
        cfg.insecure,
        config_mode,
        false,
    ) {
        cli.insecure = value;
    }

    // Global: connect_timeout
    if should_apply_config(matches.value_source("connect_timeout")) {
        if let Some(value) = cfg.connect_timeout {
            cli.connect_timeout = value;
        } else if config_mode
            && matches.value_source("connect_timeout") == Some(ValueSource::EnvVariable)
        {
            cli.connect_timeout = global::CONNECT_TIMEOUT_SECS;
        } else {
            // Keep the value from the command line, or the default.
        }
    }

    if let Some(value) = config_or_env_reset(
        matches.value_source("allow_private_network"),
        cfg.allow_private_network,
        config_mode,
        false,
    ) {
        cli.allow_private_network = value;
    }

    if let Some(value) = config_or_env_reset(
        matches.value_source("unsafe_hooks"),
        cfg.unsafe_hooks,
        config_mode,
        false,
    ) {
        cli.unsafe_hooks = value;
    }
}

/// Merges the `dns_check_mode` and `dns_check_dnssec` settings from `[global]`
/// into `cli`.
///
/// In config mode, an env-sourced `dns_check_mode` resets to `authoritative`
/// and an env-sourced `dns_check_dnssec` resets to `false`.
///
/// # Errors
///
/// Fails if the config file's `dns_check_mode` is not one of `authoritative`,
/// `cached`, or `system`.
fn apply_global_dns(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    cfg: &config::GlobalConfig,
    config_mode: bool,
) -> Result<()> {
    let cfg_dns_mode = match cfg.dns_check_mode.as_ref() {
        Some(mode_text) => Some(
            <DnsCheckMode as clap::ValueEnum>::from_str(mode_text, true).map_err(|_reason| {
                anyhow::anyhow!(
                    "config: dns_check_mode must be one of: authoritative, cached, system (got {mode_text:?})"
                )
            })?,
        ),
        None => None,
    };
    if let Some(mode) = config_or_env_reset(
        matches.value_source("dns_check_mode"),
        cfg_dns_mode,
        config_mode,
        DnsCheckMode::Authoritative,
    ) {
        cli.dns_check_mode = mode;
    }

    if let Some(value) = config_or_env_reset(
        matches.value_source("dns_check_dnssec"),
        cfg.dns_check_dnssec,
        config_mode,
        false,
    ) {
        cli.dns_check_dnssec = value;
    }
    Ok(())
}

/// Parse a config-file `output_format` strictly: unknown values are a hard
/// error (L5), never a silent fallback that could downgrade the format.
///
/// # Errors
///
/// Fails unless `value` is `text` or `json` (case-sensitive).
fn parse_output_format(value: &str) -> Result<OutputFormat> {
    match value {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => anyhow::bail!("config: output_format must be one of: text, json (got {other:?})"),
    }
}

/// Merges the `[run]` config section into `cli` when the command is `run`.
///
/// Does nothing for other commands.
///
/// # Errors
///
/// Fails if the config file has an invalid `challenge_type`,
/// `cert_key_algorithm`, or `account_key_algorithm`.
fn apply_run(
    cli: &mut Cli,
    matches: &clap::ArgMatches,
    cfg_run: &config::RunConfig,
    config_mode: bool,
) -> Result<()> {
    let Commands::Run(args) = &mut cli.command else {
        return Ok(());
    };

    if let Some((_, sub_matches)) = matches.subcommand() {
        apply_run_subcommand_fields(args, sub_matches, cfg_run, config_mode)?;
        apply_run_boolean_flags(args, sub_matches, cfg_run, config_mode);
        apply_run_account_and_persistence(args, sub_matches, cfg_run, config_mode)?;
    }
    apply_run_optionals(args, cfg_run, config_mode);
    apply_run_secrets(args, cfg_run);
    Ok(())
}

/// Merges scalar `[run]` fields that have a CLI flag, leaving explicit CLI
/// values untouched.
///
/// Covers `challenge_type`, `http_port`, `cert_output`, `key_output`,
/// `cert_key_algorithm`, `dns_propagation_concurrency`, `challenge_timeout`,
/// and `profile`. `profile` is routed through config-or-env reset, so in
/// config mode an env-sourced `ACME_PROFILE` is cleared to `None`.
///
/// # Errors
///
/// Fails if the config file's `challenge_type` is not a known ACME challenge
/// type, or `cert_key_algorithm` is not `ec-p256`, `ec-p384`, or `ed25519`.
fn apply_run_subcommand_fields(
    args: &mut RunArgs,
    sub_matches: &clap::ArgMatches,
    cfg_run: &config::RunConfig,
    config_mode: bool,
) -> Result<()> {
    {
        if config_mode && sub_matches.value_source("profile") == Some(ValueSource::EnvVariable) {
            tracing::debug!(
                "Config file mode: ignoring ACME_PROFILE env var (use --config values or pass --profile on CLI)",
            );
        }

        if should_apply_config(sub_matches.value_source("challenge_type"))
            && let Some(value) = &cfg_run.challenge_type
        {
            drop(ChallengeType::parse_strict(value).context("config: invalid challenge_type")?);
            args.challenge_type.clone_from(value);
        }
        if should_apply_config(sub_matches.value_source("http_port"))
            && let Some(value) = cfg_run.http_port
        {
            args.http_port = value;
        }
        if should_apply_config(sub_matches.value_source("cert_output"))
            && let Some(value) = &cfg_run.cert_output
        {
            args.cert_output.clone_from(value);
        }
        if should_apply_config(sub_matches.value_source("key_output"))
            && let Some(value) = &cfg_run.key_output
        {
            args.key_output.clone_from(value);
        }
        if should_apply_config(sub_matches.value_source("cert_key_algorithm"))
            && let Some(value) = &cfg_run.cert_key_algorithm
        {
            args.cert_key_algorithm = <CertKeyAlgorithm as clap::ValueEnum>::from_str(value, true)
                .map_err(|_reason| {
                    anyhow::anyhow!(
                        "config: cert_key_algorithm must be one of: ec-p256, ec-p384, ed25519 (got {value:?})"
                    )
                })?;
        }
        if should_apply_config(sub_matches.value_source("dns_propagation_concurrency"))
            && let Some(value) = cfg_run.dns_propagation_concurrency
        {
            args.dns_propagation_concurrency = value;
        }
        if should_apply_config(sub_matches.value_source("challenge_timeout"))
            && let Some(value) = cfg_run.challenge_timeout
        {
            args.challenge_timeout = value;
        }
        if let Some(profile) = config_or_env_reset(
            sub_matches.value_source("profile"),
            cfg_run.profile.clone().map(Some),
            config_mode,
            None,
        ) {
            args.profile = profile;
        }
    }
    Ok(())
}

/// Fills optional `[run]` fields from config where the field is currently
/// empty or unset (CLI or env).
///
/// Covers `domains`, `contact`, `challenge_dir`, `dns_hook`, `dns_wait`,
/// `days`, `on_challenge_ready`, `on_cert_issued`, and `reuse_key`;
/// env-sourced values are not reset here.
fn apply_run_optionals(args: &mut RunArgs, cfg_run: &config::RunConfig, config_mode: bool) {
    if args.domains.is_empty() {
        if let Some(value) = &cfg_run.domains {
            args.domains.clone_from(value);
        }
    } else if config_mode && cfg_run.domains.as_ref().is_none_or(Vec::is_empty) {
        info!(
            "Using domains from CLI: {:?} (not set in config file)",
            args.domains
        );
    } else {
        // Keep the value from the command line, or the default.
    }

    if args.contact.is_none() {
        args.contact.clone_from(&cfg_run.contact);
    }
    if args.challenge_dir.is_none() {
        args.challenge_dir.clone_from(&cfg_run.challenge_dir);
    }
    if args.dns_hook.is_none() {
        args.dns_hook.clone_from(&cfg_run.dns_hook);
    }
    if args.dns_wait.is_none() {
        args.dns_wait = cfg_run.dns_wait;
    }
    if args.days.is_none() {
        args.days = cfg_run.days;
    }
    if args.on_challenge_ready.is_none() {
        args.on_challenge_ready
            .clone_from(&cfg_run.on_challenge_ready);
    }
    if args.on_cert_issued.is_none() {
        args.on_cert_issued.clone_from(&cfg_run.on_cert_issued);
    }
    if args.reuse_key.is_none() {
        args.reuse_key.clone_from(&cfg_run.reuse_key);
    }
}

// `generate_account_key_if_missing` is the only one of these five booleans
// documented as a config-mode contract item (README's "Single-command
// container usage" section tells users to set its env var directly), so it
// alone is routed through `config_or_env_reset` for a fail-closed env reset
// in config mode. `pre_authorize`, `ari`, `reissue_on_mismatch`, and
// `print_cert` are deliberately left on the simpler CLI-or-config-implies-true
// pattern: converting them too would be unaudited scope creep with its own
// behavior changes.
/// Enables `[run]` boolean flags that are set to `true` in the config file.
///
/// `generate_account_key_if_missing` is additionally reset to `false` in
/// config mode when only the env var set it. `pre_authorize`, `ari`,
/// `reissue_on_mismatch`, and `print_cert` are only turned on (OR-ed with the
/// current value); env-sourced values for them are not reset.
fn apply_run_boolean_flags(
    args: &mut RunArgs,
    sub_matches: &clap::ArgMatches,
    cfg_run: &config::RunConfig,
    config_mode: bool,
) {
    if !args.pre_authorize && cfg_run.pre_authorize == Some(true) {
        args.pre_authorize = true;
    }
    if !args.ari && cfg_run.ari == Some(true) {
        args.ari = true;
    }
    if !args.reissue_on_mismatch && cfg_run.reissue_on_mismatch == Some(true) {
        args.reissue_on_mismatch = true;
    }
    if !args.print_cert && cfg_run.print_cert == Some(true) {
        args.print_cert = true;
    }
    if let Some(value) = config_or_env_reset(
        sub_matches.value_source("generate_account_key_if_missing"),
        cfg_run.generate_account_key_if_missing,
        config_mode,
        false,
    ) {
        args.generate_account_key_if_missing = value;
    }
}

/// Merges the account key algorithm and persistence fields from `[run]`.
///
/// `persist_policy` and `persist_until` are filled when unset. In config
/// mode, an env-sourced `account_key_algorithm` resets to `es256`.
///
/// # Errors
///
/// Fails if the config file's `account_key_algorithm` is not one of `es256`,
/// `es384`, `es512`, `rsa2048`, `rsa4096`, or `ed25519`.
fn apply_run_account_and_persistence(
    args: &mut RunArgs,
    sub_matches: &clap::ArgMatches,
    cfg_run: &config::RunConfig,
    config_mode: bool,
) -> Result<()> {
    // NB: this file imports only `anyhow::{Context, Result}` (:29) and does
    // not import `KeyAlgorithm` or the `ValueEnum` trait — hence the
    // fully-qualified paths.
    let parsed: Option<KeyAlgorithm> = cfg_run
        .account_key_algorithm
        .as_deref()
        .map(|value| {
            <KeyAlgorithm as clap::ValueEnum>::from_str(value, true).map_err(|_reason| {
                anyhow::anyhow!(
                    "config: account_key_algorithm must be one of: es256, es384, es512, rsa2048, rsa4096, ed25519 (got {value:?})"
                )
            })
        })
        .transpose()?;
    if let Some(value) = config_or_env_reset(
        sub_matches.value_source("account_key_algorithm"),
        parsed,
        config_mode,
        KeyAlgorithm::Es256,
    ) {
        args.account_key_algorithm = value;
    }

    if args.persist_policy.is_none() {
        args.persist_policy.clone_from(&cfg_run.persist_policy);
    }
    if args.persist_until.is_none() {
        args.persist_until = cfg_run.persist_until;
    }
    Ok(())
}

/// Fills `key_password_file`, `eab_kid`, and `eab_hmac_key` from `[run]` when
/// the field is unset.
///
/// Env-sourced values are kept even in config mode.
fn apply_run_secrets(args: &mut RunArgs, cfg_run: &config::RunConfig) {
    // Secrets remain allowed from env even in config mode:
    //   key_password_file, eab_kid, eab_hmac_key
    if args.key_password_file.is_none() {
        args.key_password_file
            .clone_from(&cfg_run.key_password_file);
    }
    if args.eab_kid.is_none() {
        args.eab_kid.clone_from(&cfg_run.eab_kid);
    }
    if args.eab_hmac_key.is_none() {
        args.eab_hmac_key.clone_from(&cfg_run.eab_hmac_key);
    }
}

/// Resets an env-sourced `--profile` to `None` on `order` in config mode.
///
/// This command has no config section, so no config value is applied.
fn apply_order(cli: &mut Cli, matches: &clap::ArgMatches, config_mode: bool) {
    let Commands::Order {
        profile,
        domains: _,
    } = &mut cli.command
    else {
        return;
    };
    let Some((_, sub_matches)) = matches.subcommand() else {
        return;
    };
    if let Some(configured) = config_or_env_reset::<Option<String>>(
        sub_matches.value_source("profile"),
        None,
        config_mode,
        None,
    ) {
        *profile = configured;
    }
}

/// Fills `contact`, `eab_kid`, and `eab_hmac_key` on `account` from config
/// when empty or unset.
///
/// Does nothing for other commands.
fn apply_account(cli: &mut Cli, cfg_acct: &config::AccountConfig) {
    let Commands::Account {
        ref mut contact,
        ref mut eab_kid,
        ref mut eab_hmac_key,
        agree_tos: _,
    } = cli.command
    else {
        return;
    };

    if contact.is_empty()
        && let Some(value) = &cfg_acct.contact
    {
        contact.clone_from(value);
    }
    if eab_kid.is_none() {
        eab_kid.clone_from(&cfg_acct.eab_kid);
    }
    if eab_hmac_key.is_none() {
        eab_hmac_key.clone_from(&cfg_acct.eab_hmac_key);
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_panics_doc,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(
        clippy::expect_used,
        clippy::panic,
        reason = "a test fails by panicking"
    )]

    use crate::cli::CertKeyAlgorithm;
    use crate::config::Config;
    use crate::defaults::global;
    use crate::types::ChallengeType;
    use clap::parser::ValueSource;

    use super::{config_or_env_reset, should_apply_config};
    use crate::dns_check::DnsCheckMode;

    #[test]
    fn apply_config_merges_global_and_run_end_to_end() {
        use clap::{CommandFactory as _, Parser as _};

        use super::apply_config;
        use crate::cli::{Cli, Commands};

        let toml = r#"
[global]
directory = "https://cfg.example/dir"
connect_timeout = 22
dns_check_mode = "cached"

[run]
domains = ["a.example.com"]
challenge_type = "dns-01"
challenge_timeout = 111
pre_authorize = true
eab_kid = "kid-from-config"
"#;
        let config: Config = toml::from_str(toml).expect("fixture parses");

        let argv = ["acme-client-rs", "run", "--account-key", "/tmp/k.pem"];
        let matches = Cli::command()
            .try_get_matches_from(argv)
            .expect("argv parses");
        let mut cli = Cli::try_parse_from(argv).expect("argv parses");

        apply_config(&mut cli, &matches, &config, true).expect("merge succeeds");

        assert_eq!(cli.directory, "https://cfg.example/dir");
        assert_eq!(cli.connect_timeout, 22);
        assert_eq!(cli.dns_check_mode, DnsCheckMode::Cached);

        let Commands::Run(run_args) = &cli.command else {
            panic!("expected run command");
        };
        assert_eq!(run_args.domains, vec!["a.example.com".to_owned()]);
        assert_eq!(run_args.challenge_type, "dns-01");
        assert_eq!(run_args.challenge_timeout, 111);
        assert!(run_args.pre_authorize);
        assert_eq!(run_args.eab_kid.as_deref(), Some("kid-from-config"));
    }

    // W5: `apply_config_merges_global_and_run_end_to_end` above never sets an
    // env var, so it cannot exercise the env-reset path. A pure unit test of
    // `config_or_env_reset` (see `h1_insecure_is_failclosed` below) is also
    // not enough - it would pass whether or not
    // `apply_run_boolean_flags`/`apply_run_account_and_persistence` actually
    // route these two fields through the helper. This test builds real
    // `ArgMatches` with both env vars set and neither field present in the
    // config file, so in config mode both must reset to their secure
    // built-in defaults rather than leaking the env value through.
    #[test]
    fn w5_config_mode_resets_env_sourced_generate_key_and_algorithm() {
        use clap::{CommandFactory as _, Parser as _};

        use super::apply_config;
        use crate::cli::{Cli, Commands};
        use crate::jws::KeyAlgorithm;

        let toml = r#"
[run]
domains = ["a.example.com"]
"#;
        let config: Config = toml::from_str(toml).expect("fixture parses");
        let argv = ["acme-client-rs", "run", "--account-key", "/tmp/k.pem"];

        temp_env::with_vars(
            [
                ("ACME_GENERATE_ACCOUNT_KEY_IF_MISSING", Some("true")),
                ("ACME_ACCOUNT_KEY_ALGORITHM", Some("rsa4096")),
            ],
            || {
                let matches = Cli::command()
                    .try_get_matches_from(argv)
                    .expect("argv parses");
                let mut cli = Cli::try_parse_from(argv).expect("argv parses");

                assert_eq!(
                    matches
                        .subcommand()
                        .expect("run subcommand")
                        .1
                        .value_source("generate_account_key_if_missing"),
                    Some(ValueSource::EnvVariable),
                    "fixture invalid: expected the env var to be the source clap picked up"
                );

                apply_config(&mut cli, &matches, &config, true).expect("merge succeeds");

                let Commands::Run(run_args) = &cli.command else {
                    panic!("expected run command");
                };
                assert!(
                    !run_args.generate_account_key_if_missing,
                    "env-sourced true must reset to the secure default in config mode"
                );
                assert_eq!(
                    run_args.account_key_algorithm,
                    KeyAlgorithm::Es256,
                    "env-sourced rsa4096 must reset to the default in config mode"
                );
            },
        );
    }

    // H1: an env-sourced safety toggle with no config override must reset to
    // the secure default in config mode (fail-closed); CLI and config still win.
    #[test]
    fn h1_config_mode_resets_env_safety_toggles() {
        assert_eq!(
            config_or_env_reset(Some(ValueSource::CommandLine), Some(true), true, false),
            None,
        );
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::CommandLine), None, true, false),
            None,
        );
        assert_eq!(
            config_or_env_reset(Some(ValueSource::EnvVariable), Some(true), true, false),
            Some(true),
        );
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::EnvVariable), None, true, false),
            Some(false),
        );
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::EnvVariable), None, false, false),
            None,
        );
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::DefaultValue), None, true, false),
            None,
        );
        assert_eq!(config_or_env_reset::<bool>(None, None, true, false), None);
        assert_eq!(
            config_or_env_reset(
                Some(ValueSource::EnvVariable),
                None,
                true,
                DnsCheckMode::Authoritative,
            ),
            Some(DnsCheckMode::Authoritative),
        );
    }

    #[test]
    fn h1_secure_defaults_are_failclosed() {
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::EnvVariable), None, true, false),
            Some(false),
        );
    }

    // E2: ACME_INSECURE must fail-closed in config mode — env is dropped,
    // explicit `--insecure` on the CLI always wins, and `insecure = true`
    // in the config file is honored.
    #[test]
    fn h1_insecure_is_failclosed() {
        // (a) env ACME_INSECURE=true + config file WITHOUT `insecure` → false
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::EnvVariable), None, true, false),
            Some(false),
        );
        // (b) config `insecure = true` (any source on CLI other than CommandLine) → true
        assert_eq!(
            config_or_env_reset(Some(ValueSource::EnvVariable), Some(true), true, false),
            Some(true),
        );
        assert_eq!(
            config_or_env_reset(Some(ValueSource::DefaultValue), Some(true), true, false),
            Some(true),
        );
        // (c) explicit `--insecure` CLI flag + config file → CLI wins (leave current value)
        assert_eq!(
            config_or_env_reset(Some(ValueSource::CommandLine), Some(false), true, false),
            None,
        );
        assert_eq!(
            config_or_env_reset::<bool>(Some(ValueSource::CommandLine), None, true, false),
            None,
        );
    }

    // L3: config-mode reset literals must track the defaults module, not drift.
    #[test]
    fn l3_reset_literals_match_defaults_module() {
        assert_eq!(global::DIRECTORY_URL, "https://localhost:14000/dir",);
        assert_eq!(global::ACCOUNT_KEY_FILE, "account.key");
        assert_eq!(global::CONNECT_TIMEOUT_SECS, 15);
    }

    // L2: env-sourced profile must clear to None in config mode; config/CLI win.
    #[test]
    fn l2_profile_env_reset_in_config_mode() {
        assert_eq!(
            config_or_env_reset::<Option<String>>(Some(ValueSource::EnvVariable), None, true, None,),
            Some(None),
        );
        assert_eq!(
            config_or_env_reset(
                Some(ValueSource::EnvVariable),
                Some(Some("shortlived".to_owned())),
                true,
                None,
            ),
            Some(Some("shortlived".to_owned())),
        );
        assert_eq!(
            config_or_env_reset::<Option<String>>(Some(ValueSource::CommandLine), None, true, None,),
            None,
        );
        assert_eq!(
            config_or_env_reset::<Option<String>>(
                Some(ValueSource::EnvVariable),
                None,
                false,
                None,
            ),
            None,
        );
    }

    #[test]
    fn should_apply_config_cli_wins() {
        assert!(!should_apply_config(Some(ValueSource::CommandLine)));
        assert!(should_apply_config(Some(ValueSource::EnvVariable)));
        assert!(should_apply_config(Some(ValueSource::DefaultValue)));
        assert!(should_apply_config(None));
    }

    #[test]
    fn l5_output_format_parses_both_and_rejects_unknown() {
        use super::parse_output_format;
        use crate::cli::OutputFormat;
        assert!(matches!(
            parse_output_format("text").expect("text"),
            OutputFormat::Text
        ));
        assert!(matches!(
            parse_output_format("json").expect("json"),
            OutputFormat::Json
        ));
        assert!(parse_output_format("yaml").is_err());
        assert!(parse_output_format("JSON").is_err());
        assert!(parse_output_format("").is_err());
    }

    #[test]
    fn l5_unknown_challenge_and_key_algorithm_are_errors() {
        assert!(
            ChallengeType::parse_strict("bogus-99").is_err(),
            "must fail"
        );
        assert!(
            ChallengeType::parse_strict("http-01").is_ok(),
            "must succeed"
        );
        assert!(
            <CertKeyAlgorithm as clap::ValueEnum>::from_str("rsa-9000", true).is_err(),
            "must fail"
        );
        assert!(
            <CertKeyAlgorithm as clap::ValueEnum>::from_str("ec-p256", true).is_ok(),
            "must succeed"
        );
    }
}
