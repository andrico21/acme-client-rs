//! Configuration subcommands (generate-config, show-config).

use crate::config;
use crate::config::AccountConfig;
use crate::config::Config;
use crate::config::GlobalConfig;
use crate::config::RunConfig;
use std::path::Path;

use anyhow::Result;
use clap::parser::ValueSource;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::Value as JsonValue;

use crate::cli::{Cli, OutputFormat};
use crate::defaults;
use crate::{out, outln};

/// Writes the commented TOML template to stdout unless `silent` is true.
///
/// # Errors
///
/// Never fails; the `Result` exists only because every command handler returns one.
#[expect(
    clippy::unnecessary_wraps,
    reason = "every command handler returns a `Result`"
)]
pub(crate) fn cmd_generate_config(silent: bool) -> Result<()> {
    if !silent {
        out!("{}", config::generate_template());
    }
    Ok(())
}

/// Prints the effective configuration as JSON or aligned text for `show-config`.
///
/// Returns without output when `cli.silent` is set.
///
/// # Errors
///
/// Fails only when JSON output is selected and `serde_json::to_string_pretty`
/// fails to serialize the assembled document.
pub(crate) fn cmd_show_config(
    cli: &Cli,
    loaded_config: Option<&Config>,
    matches: &clap::ArgMatches,
    verbose: bool,
    show_secrets: bool,
    config_mode: bool,
) -> Result<()> {
    if cli.silent {
        return Ok(());
    }
    let ctx = RenderContext {
        cli,
        loaded_config,
        matches,
        verbose,
        show_secrets,
        config_mode,
        config_path: cli.config.as_ref().map(|path| path.display().to_string()),
    };
    let ir = build_ir(&ctx);
    if cli.output_format == OutputFormat::Json {
        render_json(&ctx, &ir)
    } else {
        render_text(&ctx, &ir);
        Ok(())
    }
}

// ─── Shared rendering context ─────────────────────────────────────────────────

/// Rendering state shared by the IR builders and both output emitters.
struct RenderContext<'ctx> {
    /// Parsed command-line options after config/env merging.
    cli: &'ctx Cli,
    /// Loaded config file, or `None` when no config file was given.
    loaded_config: Option<&'ctx Config>,
    /// Raw clap matches, used to look up each option's value source.
    matches: &'ctx clap::ArgMatches,
    /// Whether to include per-field source labels (`source` in JSON, appended
    /// annotations in text).
    verbose: bool,
    /// Whether secret values are printed instead of `[REDACTED]`.
    show_secrets: bool,
    /// Whether a config file is loaded (env values other than secrets are ignored).
    config_mode: bool,
    /// Display path of the loaded config file, or `None` if none was given.
    config_path: Option<String>,
}

impl RenderContext<'_> {
    /// Returns the `[global]` section, or `None` when no config file was loaded.
    fn cfg_g(&self) -> Option<&GlobalConfig> {
        self.loaded_config.map(|config| &config.global)
    }
    /// Returns the `[run]` section, or `None` when no config file was loaded.
    fn cfg_run(&self) -> Option<&RunConfig> {
        self.loaded_config.map(|config| &config.run)
    }
    /// Returns the `[account]` section, or `None` when no config file was loaded.
    fn cfg_acct(&self) -> Option<&AccountConfig> {
        self.loaded_config.map(|config| &config.account)
    }
    /// Returns whether a config file was loaded.
    const fn has_config(&self) -> bool {
        self.loaded_config.is_some()
    }

    /// Source resolver for a global field (CLI > env/config > default).
    ///
    /// In the new model:
    ///   `config_mode`: CLI > config > default (env ignored except secrets)
    ///   no config:   CLI > env > default.
    fn global_source(&self, id: &str, has_config_val: bool) -> &'static str {
        match self.matches.value_source(id) {
            Some(ValueSource::CommandLine) => "cli",
            Some(ValueSource::EnvVariable) if self.config_mode && has_config_val => "config",
            Some(ValueSource::EnvVariable) if self.config_mode => "default",
            Some(ValueSource::EnvVariable) => "env",
            Some(ValueSource::DefaultValue) if has_config_val => "config",
            Some(ValueSource::DefaultValue) => "default",
            _ if has_config_val => "config",
            _ => "default",
        }
    }

    /// Source resolver for a `[run]` or `[account]` config-only field.
    const fn cfg_source(has_val: bool) -> &'static str {
        if has_val { "config" } else { "default" }
    }

    /// Render an optional secret, honoring `--show-secrets`.
    /// Returns `Some("[REDACTED]" | "<value>")` or `None`.
    fn redact_secret(&self, secret: Option<&SecretString>) -> Option<String> {
        match secret {
            Some(_) if !self.show_secrets => Some("[REDACTED]".to_owned()),
            Some(shown) => Some(shown.expose_secret().to_owned()),
            None => None,
        }
    }

    /// Render an optional secret as a plain string for text output.
    fn opt_secret_string(&self, secret: Option<&SecretString>) -> String {
        match secret {
            Some(_) if !self.show_secrets => "[REDACTED]".to_owned(),
            Some(shown) => shown.expose_secret().to_owned(),
            None => "(not set)".to_owned(),
        }
    }

    /// `"  ({src})"` if verbose, else empty - used to annotate text output.
    fn src_annot(&self, source: &str) -> String {
        if self.verbose {
            format!("  ({source})")
        } else {
            String::new()
        }
    }
}

// Stateless display helpers (pure, no context needed).
/// Formats an optional string, rendering `None` as `(not set)`.
fn opt_str(value: Option<&str>) -> String {
    value.unwrap_or("(not set)").to_owned()
}
/// Formats an optional path for display, rendering `None` as `(not set)`.
fn opt_path(value: Option<&Path>) -> String {
    value.map_or_else(|| "(not set)".to_owned(), |path| path.display().to_string())
}
/// Formats an optional `u64`, rendering `None` as `(not set)`.
fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "(not set)".to_owned(), |n| n.to_string())
}
/// Formats an optional `u32`, rendering `None` as `(not set)`.
fn opt_u32(value: Option<u32>) -> String {
    value.map_or_else(|| "(not set)".to_owned(), |n| n.to_string())
}
/// Formats an optional `u16`, rendering `None` as the default HTTP port (`80`).
fn opt_u16(value: Option<u16>) -> String {
    value.map_or_else(|| defaults::run::HTTP_PORT.to_string(), |n| n.to_string())
}
/// Formats an optional boolean, rendering `None` as `false`.
fn opt_bool(value: Option<bool>) -> String {
    value.unwrap_or(false).to_string()
}

// ─── Intermediate representation ──────────────────────────────────────────────
//
// One IR shared by both emitters. Each entry carries:
//   * the JSON key / clap arg id (`key`);
//   * the pre-aligned text label (e.g. `"  directory       = "`) — text
//     alignment varies per field, so labels are baked at populate time;
//   * a typed `json_value` (so JSON keeps its booleans/numbers/null/array shape);
//   * a pre-formatted `text_value` (rendered through the redact/opt helpers);
//   * per-format source labels — `Option<&'static str>` so each emitter can
//     decide independently. `None` ≙ no source line emitted.
//
// JSON and text INFER `[run]` sources DIFFERENTLY today (JSON compares the
// rendered value to the per-key default; text uses `Option::is_some` on the
// raw config). The two formats can therefore disagree on a config key set to
// its default — preserved by storing `json_source` and `text_source`
// independently. The golden fixture exercises this with `connect_timeout = 15`.

/// One rendered configuration field shared by the JSON and text emitters.
struct FieldEntry {
    /// JSON key for this field (for `[global]` fields, also the clap argument id).
    key: &'static str,
    /// Pre-aligned label (including ` = `) for text output.
    text_label: &'static str,
    /// Typed value emitted in JSON output.
    json_value: JsonValue,
    /// Pre-formatted value emitted in text output.
    text_value: String,
    /// Source label for JSON output, or `None` when `verbose` is off.
    json_source: Option<&'static str>,
    /// Source label for text output, or `None` when `verbose` is off.
    text_source: Option<&'static str>,
}

/// Intermediate representation of all configuration sections to render.
struct Ir {
    /// Fields of the always-present `[global]` section.
    global: Vec<FieldEntry>,
    /// Fields of the `[run]` section, or `None` when no config file was loaded.
    run: Option<Vec<FieldEntry>>,
    /// Fields of the `[account]` section, or `None` when no config file was loaded.
    account: Option<Vec<FieldEntry>>,
}

/// Builds the IR: `[global]` always, `[run]` and `[account]` only when a config
/// file was loaded.
fn build_ir(ctx: &RenderContext<'_>) -> Ir {
    Ir {
        global: build_global(ctx),
        run: ctx.cfg_run().map(|cfg_run| build_run(ctx, cfg_run)),
        account: ctx.cfg_acct().map(|section| build_account(ctx, section)),
    }
}

// Conversions from raw types to JSON values.
/// Converts any value implementing `Into<String>` into a JSON string.
fn jstr<S>(text: S) -> JsonValue
where
    S: Into<String>,
{
    JsonValue::String(text.into())
}
/// Converts an optional string into a JSON string, or `null` for `None`.
fn jopt_str(text: Option<&str>) -> JsonValue {
    text.map_or(JsonValue::Null, jstr)
}
/// Converts an optional path into a JSON string of its display form, or `null` for `None`.
fn jopt_path(path: Option<&Path>) -> JsonValue {
    path.map_or(JsonValue::Null, |given| jstr(given.display().to_string()))
}
/// Converts an optional `u64` into a JSON number, or `null` for `None`.
fn jopt_u64(value: Option<u64>) -> JsonValue {
    value.map_or(JsonValue::Null, |n| JsonValue::Number(n.into()))
}
/// Converts an optional `u32` into a JSON number, or `null` for `None`.
fn jopt_u32(value: Option<u32>) -> JsonValue {
    value.map_or(JsonValue::Null, |n| JsonValue::Number(n.into()))
}

// Per-field push! macro keeps each section table compact and readable.
// Without it, rustfmt explodes 5-arg `push(...)` calls into 6 lines apiece,
// inflating the section tables to ~140 LOC of pure boilerplate.
/// Pushes a `FieldEntry` with the given key, label, values and source labels.
macro_rules! field {
    ($vec:ident, $key:literal, $label:literal, $jv:expr, $tv:expr,
     $jsrc:expr, $tsrc:expr) => {
        $vec.push(FieldEntry {
            key: $key,
            text_label: $label,
            json_value: $jv,
            text_value: $tv,
            json_source: $jsrc,
            text_source: $tsrc,
        });
    };
}

/// Builds the `[global]` field entries in render order.
fn build_global(ctx: &RenderContext<'_>) -> Vec<FieldEntry> {
    let mut out = Vec::with_capacity(10);
    global_push_identity(&mut out, ctx);
    global_push_network(&mut out, ctx);
    out
}

/// Endpoint / credential / output-shape fields, in render order.
fn global_push_identity(out: &mut Vec<FieldEntry>, ctx: &RenderContext<'_>) {
    let cli = ctx.cli;
    let cfg_g = ctx.cfg_g();
    let src = |key: &'static str, has: bool| ctx.verbose.then(|| ctx.global_source(key, has));

    let dir_has = cfg_g.and_then(|config| config.directory.as_ref()).is_some();
    let key_has = cfg_g
        .and_then(|config| config.account_key.as_ref())
        .is_some();
    let url_has = cfg_g
        .and_then(|config| config.account_url.as_ref())
        .is_some();
    let fmt_has = cfg_g
        .and_then(|config| config.output_format.as_ref())
        .is_some();

    let dir = cli.directory.clone();
    let akey = cli.account_key.display().to_string();
    let fmt = if cli.output_format == OutputFormat::Json {
        "json"
    } else {
        "text"
    };

    field!(
        out,
        "directory",
        "  directory       = ",
        jstr(dir.clone()),
        dir,
        src("directory", dir_has),
        src("directory", dir_has)
    );
    field!(
        out,
        "account_key",
        "  account_key     = ",
        jstr(akey.clone()),
        akey,
        src("account_key", key_has),
        src("account_key", key_has)
    );
    field!(
        out,
        "account_url",
        "  account_url     = ",
        jopt_str(cli.account_url.as_deref()),
        opt_str(cli.account_url.as_deref()),
        src("account_url", url_has),
        src("account_url", url_has)
    );
    field!(
        out,
        "output_format",
        "  output_format   = ",
        jstr(fmt),
        fmt.to_owned(),
        src("output_format", fmt_has),
        src("output_format", fmt_has)
    );
}

/// Network-policy and safety toggles, in render order.
fn global_push_network(out: &mut Vec<FieldEntry>, ctx: &RenderContext<'_>) {
    let cli = ctx.cli;
    let cfg_g = ctx.cfg_g();
    let src = |key: &'static str, has: bool| ctx.verbose.then(|| ctx.global_source(key, has));

    let ins_has = cfg_g.and_then(|config| config.insecure).is_some();
    let ct_has = cfg_g.and_then(|config| config.connect_timeout).is_some();
    let apn_has = cfg_g
        .and_then(|config| config.allow_private_network)
        .is_some();
    let dcm_has = cfg_g
        .and_then(|config| config.dns_check_mode.as_ref())
        .is_some();
    let dnssec_has = cfg_g.and_then(|config| config.dns_check_dnssec).is_some();
    let uh_has = cfg_g.and_then(|config| config.unsafe_hooks).is_some();

    // Text mode renders Debug form ("Authoritative") — kept verbatim per byte-identity.
    let dcm_text = format!("{:?}", cli.dns_check_mode);
    let dcm_json = dcm_text.to_lowercase();

    field!(
        out,
        "insecure",
        "  insecure        = ",
        JsonValue::Bool(cli.insecure),
        cli.insecure.to_string(),
        src("insecure", ins_has),
        src("insecure", ins_has)
    );
    field!(
        out,
        "connect_timeout",
        "  connect_timeout = ",
        JsonValue::Number(cli.connect_timeout.into()),
        cli.connect_timeout.to_string(),
        src("connect_timeout", ct_has),
        src("connect_timeout", ct_has)
    );
    field!(
        out,
        "allow_private_network",
        "  allow_private_network = ",
        JsonValue::Bool(cli.allow_private_network),
        cli.allow_private_network.to_string(),
        src("allow_private_network", apn_has),
        src("allow_private_network", apn_has)
    );
    field!(
        out,
        "dns_check_mode",
        "  dns_check_mode  = ",
        jstr(dcm_json),
        dcm_text,
        src("dns_check_mode", dcm_has),
        src("dns_check_mode", dcm_has)
    );
    field!(
        out,
        "dns_check_dnssec",
        "  dns_check_dnssec = ",
        JsonValue::Bool(cli.dns_check_dnssec),
        cli.dns_check_dnssec.to_string(),
        src("dns_check_dnssec", dnssec_has),
        src("dns_check_dnssec", dnssec_has)
    );
    field!(
        out,
        "unsafe_hooks",
        "  unsafe_hooks    = ",
        JsonValue::Bool(cli.unsafe_hooks),
        cli.unsafe_hooks.to_string(),
        src("unsafe_hooks", uh_has),
        src("unsafe_hooks", uh_has)
    );
}

/// Builds the `[run]` field entries in render order. JSON sources come from
/// `json_value_has_non_default`; text sources come from whether the config
/// field is `Some`.
fn build_run(ctx: &RenderContext<'_>, cfg_run: &RunConfig) -> Vec<FieldEntry> {
    let mut out = Vec::with_capacity(24);
    {
        // Per-format source rules:
        //   JSON: legacy quirk — compare the typed json_value against the
        //   per-key default (`json_value_has_non_default`), preserving the
        //   "default-valued config still annotates as (default)" behaviour.
        //   Text: pure `Option::is_some` on the raw config field.
        let mut push = |key: &'static str,
                        text_label: &'static str,
                        json_value: JsonValue,
                        text_value: String,
                        has_cfg_text: bool| {
            let json_source = ctx
                .verbose
                .then(|| RenderContext::cfg_source(json_value_has_non_default(&json_value)));
            let text_source = ctx.verbose.then(|| RenderContext::cfg_source(has_cfg_text));
            out.push(FieldEntry {
                key,
                text_label,
                json_value,
                text_value,
                json_source,
                text_source,
            });
        };

        run_push_identifiers(&mut push, cfg_run);
        run_push_challenge_settings(&mut push, cfg_run);
        run_push_io_and_eab(&mut push, ctx, cfg_run);
        run_push_misc(&mut push, cfg_run);
    }
    out
}

/// Callback used by the `[run]` builders to append one field entry.
///
/// The arguments are key, text label, JSON value, text value, and whether the
/// config file set the field (used for the text source; JSON derives its
/// source from the value).
type RunPush<'ctx> = dyn FnMut(&'static str, &'static str, JsonValue, String, bool) + 'ctx;

/// Certificate subject fields, in render order.
fn run_push_identifiers(push: &mut RunPush<'_>, cfg_run: &RunConfig) {
    // Legacy serde-derive shape: None → `null` for JSON; the text emitter
    // still renders `[]` because it goes through Debug formatting on the
    // dereffed slice. Kept asymmetric on purpose for byte-identity.
    push(
        "domains",
        "  domains            = ",
        cfg_run.domains.as_ref().map_or(JsonValue::Null, |names| {
            JsonValue::Array(names.iter().map(|name| jstr(name.clone())).collect())
        }),
        format!("{:?}", cfg_run.domains.as_deref().unwrap_or(&[])),
        cfg_run.domains.is_some(),
    );
    push(
        "contact",
        "  contact            = ",
        jopt_str(cfg_run.contact.as_deref()),
        opt_str(cfg_run.contact.as_deref()),
        cfg_run.contact.is_some(),
    );
    let challenge_type = cfg_run
        .challenge_type
        .as_deref()
        .unwrap_or(defaults::run::CHALLENGE_TYPE)
        .to_owned();
    push(
        "challenge_type",
        "  challenge_type     = ",
        jstr(&challenge_type),
        challenge_type,
        cfg_run.challenge_type.is_some(),
    );
}

/// Challenge transport and timing fields, in render order.
fn run_push_challenge_settings(push: &mut RunPush<'_>, cfg_run: &RunConfig) {
    push(
        "http_port",
        "  http_port          = ",
        JsonValue::Number(cfg_run.http_port.unwrap_or(defaults::run::HTTP_PORT).into()),
        opt_u16(cfg_run.http_port),
        cfg_run.http_port.is_some(),
    );
    push(
        "challenge_dir",
        "  challenge_dir      = ",
        jopt_path(cfg_run.challenge_dir.as_deref()),
        opt_path(cfg_run.challenge_dir.as_deref()),
        cfg_run.challenge_dir.is_some(),
    );
    push(
        "dns_hook",
        "  dns_hook           = ",
        jopt_path(cfg_run.dns_hook.as_deref()),
        opt_path(cfg_run.dns_hook.as_deref()),
        cfg_run.dns_hook.is_some(),
    );
    push(
        "dns_wait",
        "  dns_wait           = ",
        jopt_u64(cfg_run.dns_wait),
        opt_u64(cfg_run.dns_wait),
        cfg_run.dns_wait.is_some(),
    );
    let dns_concurrency = cfg_run
        .dns_propagation_concurrency
        .unwrap_or(defaults::run::DNS_PROPAGATION_CONCURRENCY);
    push(
        "dns_propagation_concurrency",
        "  dns_propagation_concurrency = ",
        // Legacy: serializes the raw Option (so None → null), even though
        // the text emitter substitutes the default value when None.
        cfg_run
            .dns_propagation_concurrency
            .map_or(JsonValue::Null, |value| {
                JsonValue::Number(value.get().into())
            }),
        dns_concurrency.to_string(),
        cfg_run.dns_propagation_concurrency.is_some(),
    );
    let challenge_timeout = cfg_run
        .challenge_timeout
        .unwrap_or(defaults::run::CHALLENGE_TIMEOUT_SECS);
    push(
        "challenge_timeout",
        "  challenge_timeout  = ",
        JsonValue::Number(challenge_timeout.into()),
        challenge_timeout.to_string(),
        cfg_run.challenge_timeout.is_some(),
    );
}

/// Output paths, hooks and EAB credentials, in render order.
fn run_push_io_and_eab(push: &mut RunPush<'_>, ctx: &RenderContext<'_>, cfg_run: &RunConfig) {
    let cert_output = cfg_run.cert_output.as_ref().map_or_else(
        || defaults::run::CERT_OUTPUT_FILE.to_owned(),
        |path| path.display().to_string(),
    );
    push(
        "cert_output",
        "  cert_output        = ",
        jstr(&cert_output),
        cert_output,
        cfg_run.cert_output.is_some(),
    );
    let key_output = cfg_run.key_output.as_ref().map_or_else(
        || defaults::run::KEY_OUTPUT_FILE.to_owned(),
        |path| path.display().to_string(),
    );
    push(
        "key_output",
        "  key_output         = ",
        jstr(&key_output),
        key_output,
        cfg_run.key_output.is_some(),
    );
    push(
        "days",
        "  days               = ",
        jopt_u32(cfg_run.days),
        opt_u32(cfg_run.days),
        cfg_run.days.is_some(),
    );
    push(
        "key_password_file",
        "  key_password_file  = ",
        jopt_path(cfg_run.key_password_file.as_deref()),
        opt_path(cfg_run.key_password_file.as_deref()),
        cfg_run.key_password_file.is_some(),
    );
    push(
        "on_challenge_ready",
        "  on_challenge_ready = ",
        jopt_path(cfg_run.on_challenge_ready.as_deref()),
        opt_path(cfg_run.on_challenge_ready.as_deref()),
        cfg_run.on_challenge_ready.is_some(),
    );
    push(
        "on_cert_issued",
        "  on_cert_issued     = ",
        jopt_path(cfg_run.on_cert_issued.as_deref()),
        opt_path(cfg_run.on_cert_issued.as_deref()),
        cfg_run.on_cert_issued.is_some(),
    );
    push(
        "eab_kid",
        "  eab_kid            = ",
        jopt_str(cfg_run.eab_kid.as_deref()),
        opt_str(cfg_run.eab_kid.as_deref()),
        cfg_run.eab_kid.is_some(),
    );
    push(
        "eab_hmac_key",
        "  eab_hmac_key       = ",
        ctx.redact_secret(cfg_run.eab_hmac_key.as_ref())
            .map_or(JsonValue::Null, JsonValue::String),
        ctx.opt_secret_string(cfg_run.eab_hmac_key.as_ref()),
        cfg_run.eab_hmac_key.is_some(),
    );
}

/// Behaviour flags, persistence and algorithm selection, in render order.
fn run_push_misc(push: &mut RunPush<'_>, cfg_run: &RunConfig) {
    push(
        "pre_authorize",
        "  pre_authorize      = ",
        JsonValue::Bool(cfg_run.pre_authorize.unwrap_or(false)),
        opt_bool(cfg_run.pre_authorize),
        cfg_run.pre_authorize.is_some(),
    );
    push(
        "ari",
        "  ari                = ",
        JsonValue::Bool(cfg_run.ari.unwrap_or(false)),
        opt_bool(cfg_run.ari),
        cfg_run.ari.is_some(),
    );
    push(
        "reissue_on_mismatch",
        "  reissue_on_mismatch = ",
        JsonValue::Bool(cfg_run.reissue_on_mismatch.unwrap_or(false)),
        opt_bool(cfg_run.reissue_on_mismatch),
        cfg_run.reissue_on_mismatch.is_some(),
    );
    push(
        "print_cert",
        "  print_cert         = ",
        JsonValue::Bool(cfg_run.print_cert.unwrap_or(false)),
        opt_bool(cfg_run.print_cert),
        cfg_run.print_cert.is_some(),
    );
    push(
        "persist_policy",
        "  persist_policy     = ",
        jopt_str(cfg_run.persist_policy.as_deref()),
        opt_str(cfg_run.persist_policy.as_deref()),
        cfg_run.persist_policy.is_some(),
    );
    push(
        "persist_until",
        "  persist_until      = ",
        jopt_u64(cfg_run.persist_until),
        opt_u64(cfg_run.persist_until),
        cfg_run.persist_until.is_some(),
    );
    let cert_key_algorithm = cfg_run
        .cert_key_algorithm
        .as_deref()
        .unwrap_or(defaults::run::CERT_KEY_ALGORITHM)
        .to_owned();
    push(
        "cert_key_algorithm",
        "  cert_key_algorithm = ",
        jstr(&cert_key_algorithm),
        cert_key_algorithm,
        cfg_run.cert_key_algorithm.is_some(),
    );
    push(
        "profile",
        "  profile            = ",
        jopt_str(cfg_run.profile.as_deref()),
        opt_str(cfg_run.profile.as_deref()),
        cfg_run.profile.is_some(),
    );
}

/// JSON-side source quirk: the legacy renderer decided `(config|default)` by
/// comparing every rendered `[run]` value against ONE keyless chain of ALL
/// `[run]` defaults — not against the field's own default.
///
/// This false-matches
/// across keys: e.g. `days = 300` collides with the `challenge_timeout` default
/// (300) and annotates `(default)` in verbose JSON while text (`Option::is_some`)
/// says `(config)`. Replicated verbatim — cross-key false matches included —
/// because show-config output is byte-frozen.
fn json_value_has_non_default(value: &JsonValue) -> bool {
    !value.is_null()
        && *value != serde_json::json!(false)
        && *value != serde_json::json!(defaults::run::CHALLENGE_TYPE)
        && *value != serde_json::json!(defaults::run::HTTP_PORT)
        && *value != serde_json::json!(defaults::run::DNS_PROPAGATION_CONCURRENCY)
        && *value != serde_json::json!(defaults::run::CHALLENGE_TIMEOUT_SECS)
        && *value != serde_json::json!(defaults::run::CERT_OUTPUT_FILE)
        && *value != serde_json::json!(defaults::run::KEY_OUTPUT_FILE)
        && *value != serde_json::json!(defaults::run::CERT_KEY_ALGORITHM)
}

/// Builds the `[account]` field entries in render order.
fn build_account(ctx: &RenderContext<'_>, account: &AccountConfig) -> Vec<FieldEntry> {
    let mut out = Vec::with_capacity(3);
    let mut push = |key: &'static str,
                    text_label: &'static str,
                    json_value: JsonValue,
                    text_value: String,
                    has_cfg: bool| {
        let src = ctx.verbose.then(|| RenderContext::cfg_source(has_cfg));
        out.push(FieldEntry {
            key,
            text_label,
            json_value,
            text_value,
            json_source: src,
            text_source: src,
        });
    };

    push(
        "contact",
        "  contact      = ",
        account
            .contact
            .as_ref()
            .map_or(JsonValue::Null, |contacts| {
                JsonValue::Array(
                    contacts
                        .iter()
                        .map(|contact| jstr(contact.clone()))
                        .collect(),
                )
            }),
        format!("{:?}", account.contact.as_deref().unwrap_or(&[])),
        account.contact.is_some(),
    );
    push(
        "eab_kid",
        "  eab_kid      = ",
        jopt_str(account.eab_kid.as_deref()),
        opt_str(account.eab_kid.as_deref()),
        account.eab_kid.is_some(),
    );
    push(
        "eab_hmac_key",
        "  eab_hmac_key = ",
        ctx.redact_secret(account.eab_hmac_key.as_ref())
            .map_or(JsonValue::Null, JsonValue::String),
        ctx.opt_secret_string(account.eab_hmac_key.as_ref()),
        account.eab_hmac_key.is_some(),
    );

    out
}

// ─── JSON renderer ────────────────────────────────────────────────────────────

/// Writes the intermediate representation as a pretty-printed JSON object.
///
/// # Errors
///
/// Fails only if `serde_json::to_string_pretty` fails to serialize the assembled
/// JSON value.
fn render_json(ctx: &RenderContext<'_>, ir: &Ir) -> Result<()> {
    // Header keys (insertion order is authoritative under serde_json::Map).
    let mut obj = serde_json::json!({
        "command": "show-config",
        "config_file": ctx.config_path,
        "config_mode": ctx.config_mode,
        "verbose": ctx.verbose,
    });

    // `value` is inserted FIRST so `source` (when present) is appended AFTER —
    // matches the legacy `set_source` ordering.
    let section = |entries: &[FieldEntry]| -> JsonValue {
        let mut sec = serde_json::Map::with_capacity(entries.len());
        for entry in entries {
            let mut field = serde_json::Map::with_capacity(2);
            drop(field.insert("value".to_owned(), entry.json_value.clone()));
            if let Some(src) = entry.json_source {
                drop(field.insert("source".to_owned(), jstr(src)));
            }
            drop(sec.insert(entry.key.to_owned(), JsonValue::Object(field)));
        }
        JsonValue::Object(sec)
    };

    if let Some(map) = obj.as_object_mut() {
        drop(map.insert("global".to_owned(), section(&ir.global)));
        if let Some(run) = &ir.run {
            drop(map.insert("run".to_owned(), section(run)));
        }
        if let Some(account) = &ir.account {
            drop(map.insert("account".to_owned(), section(account)));
        }
    }
    outln!("{}", serde_json::to_string_pretty(&obj)?);
    Ok(())
}

// ─── Text renderer ────────────────────────────────────────────────────────────

/// Writes the intermediate representation as aligned plain text.
fn render_text(ctx: &RenderContext<'_>, ir: &Ir) {
    outln!("# Effective configuration");
    if ctx.config_mode {
        outln!("# Mode: config file (env vars ignored except secrets)");
    }
    if ctx.verbose {
        outln!("# Source annotations: (cli) (env) (config) (default)");
    }
    outln!();
    if let Some(path) = &ctx.config_path {
        outln!("Config file: {path}");
    } else {
        outln!("Config file: (none)");
    }
    outln!();

    let emit_section = |entries: &[FieldEntry]| {
        for entry in entries {
            let annot = entry
                .text_source
                .map_or(String::new(), |source| ctx.src_annot(source));
            outln!("{}{}{}", entry.text_label, entry.text_value, annot);
        }
    };

    outln!("[global]");
    emit_section(&ir.global);

    if let Some(run) = &ir.run {
        outln!();
        outln!("[run]");
        emit_section(run);
    } else if !ctx.has_config() {
        outln!();
        outln!("[run]");
        outln!("  (no config file loaded - all values from defaults)");
    } else {
        // The file has no `[run]` section.
    }

    if let Some(account) = &ir.account {
        outln!();
        outln!("[account]");
        emit_section(account);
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

    use crate::cli::Commands;
    use clap::FromArgMatches as _;
    use secrecy::SecretString;

    use super::{RenderContext, build_ir};
    use crate::cli::Cli;
    use crate::config::{AccountConfig, Config, GlobalConfig, RunConfig};

    /// Drive clap end-to-end so `value_source()` lookups behave exactly as in
    /// production — same pattern the `cli_config.rs` tests use.
    fn parse_cli(argv: &[&str]) -> (clap::ArgMatches, Cli) {
        let matches = <Cli as clap::CommandFactory>::command()
            .try_get_matches_from(argv)
            .expect("argv parses");
        let cli = Cli::from_arg_matches(&matches).expect("cli builds");
        (matches, cli)
    }

    #[test]
    fn show_config_redacts_eab_hmac_by_default() {
        // (a) Secret-redaction default: eab_hmac_key renders "[REDACTED]"
        // when show_secrets=false and the secret is set.
        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig {
                eab_hmac_key: Some(SecretString::from("PLAINTEXT-MUST-NOT-LEAK".to_owned())),
                ..Default::default()
            },
            account: AccountConfig::default(),
        };
        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config"]);
        let ctx = RenderContext {
            cli: &cli,
            loaded_config: Some(&cfg),
            matches: &matches,
            verbose: true,
            show_secrets: false,
            config_mode: true,
            config_path: None,
        };
        let ir = build_ir(&ctx);
        let run = ir.run.expect("run section populated");
        let entry = run
            .iter()
            .find(|field| field.key == "eab_hmac_key")
            .expect("eab_hmac_key in run IR");
        assert_eq!(entry.text_value, "[REDACTED]");
        assert_eq!(
            entry.json_value,
            serde_json::Value::String("[REDACTED]".to_owned())
        );
        // Plaintext must not appear in either rendered shape.
        assert!(!entry.text_value.contains("PLAINTEXT-MUST-NOT-LEAK"));
        let json_str = serde_json::to_string(&entry.json_value).expect("serialize");
        assert!(!json_str.contains("PLAINTEXT-MUST-NOT-LEAK"));
    }

    /// `run` and `show-config` must agree on the default certificate key.
    #[test]
    fn default_cert_key_is_p384() {
        let (_, run_cli) = parse_cli(&["acme-client-rs", "run", "example.com"]);
        let Commands::Run(args) = &run_cli.command else {
            panic!("not a `run` command");
        };
        assert_eq!(args.cert_key_algorithm.to_string(), "ec-p384");

        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig::default(),
            account: AccountConfig::default(),
        };
        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config"]);
        let ir = build_ir(&RenderContext {
            cli: &cli,
            loaded_config: Some(&cfg),
            matches: &matches,
            verbose: true,
            show_secrets: false,
            config_mode: true,
            config_path: None,
        });
        let run = ir.run.expect("run section populated");
        let entry = run
            .iter()
            .find(|field| field.key == "cert_key_algorithm")
            .expect("cert_key_algorithm in run IR");
        assert_eq!(entry.text_value, "ec-p384");
    }

    #[test]
    fn show_config_text_renders_unset_optional_as_not_set() {
        // (b) An unset optional renders "(not set)" in text mode.
        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig {
                contact: None,
                ..Default::default()
            },
            account: AccountConfig::default(),
        };
        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config"]);
        let ctx = RenderContext {
            cli: &cli,
            loaded_config: Some(&cfg),
            matches: &matches,
            verbose: false,
            show_secrets: false,
            config_mode: true,
            config_path: None,
        };
        let ir = build_ir(&ctx);
        let run = ir.run.expect("run section populated");
        let entry = run
            .iter()
            .find(|field| field.key == "contact")
            .expect("contact in run IR");
        assert_eq!(entry.text_value, "(not set)");
    }

    #[test]
    fn show_config_verbose_text_annotation_is_two_spaces_paren_source() {
        // (c) Verbose source annotation format: text annotations are
        // EXACTLY two spaces + "(source)" appended (e.g. `value  (config)`).
        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig {
                challenge_type: Some("dns-01".to_owned()),
                ..Default::default()
            },
            account: AccountConfig::default(),
        };
        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config", "--verbose"]);
        let ctx = RenderContext {
            cli: &cli,
            loaded_config: Some(&cfg),
            matches: &matches,
            verbose: true,
            show_secrets: false,
            config_mode: true,
            config_path: None,
        };
        let ir = build_ir(&ctx);
        let run = ir.run.expect("run section populated");
        let entry = run
            .iter()
            .find(|field| field.key == "challenge_type")
            .expect("challenge_type in run IR");
        let label = entry
            .text_source
            .expect("verbose mode populates text_source");
        assert_eq!(label, "config");
        // Annotation appended by render_text is `"  (label)"` —
        // exactly two spaces, then the source label in parentheses.
        let annot = ctx.src_annot(label);
        assert_eq!(annot, "  (config)");
    }

    #[test]
    fn show_config_json_source_quirk_cross_key_default_collision() {
        // (d) Legacy JSON-source quirk lock: the JSON side compares each value
        // against ALL [run] defaults (keyless chain), so days=300 — colliding
        // with the challenge_timeout default (300) — annotates "(default)" in
        // verbose JSON while text (Option::is_some) says "(config)". This
        // byte-frozen divergence is deliberate; do not "fix" it per-key.
        let cfg = Config {
            global: GlobalConfig::default(),
            run: RunConfig {
                days: Some(300),
                ..Default::default()
            },
            account: AccountConfig::default(),
        };
        let (matches, cli) = parse_cli(&["acme-client-rs", "show-config", "--verbose"]);
        let ctx = RenderContext {
            cli: &cli,
            loaded_config: Some(&cfg),
            matches: &matches,
            verbose: true,
            show_secrets: false,
            config_mode: true,
            config_path: None,
        };
        let ir = build_ir(&ctx);
        let run = ir.run.expect("run section populated");
        let entry = run
            .iter()
            .find(|field| field.key == "days")
            .expect("days in run IR");
        assert_eq!(entry.json_source, Some("default"));
        assert_eq!(entry.text_source, Some("config"));
    }
}
