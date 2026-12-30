//! Step 2 (or 3, with `--pre-authorize`) of the `run` flow: order placement.
//!
//! Validates the requested profile against the CA's advertised list, builds
//! the identifier vector, and submits either a fresh `newOrder` or an
//! ARI-driven `newOrder` carrying the `replaces` field.

use crate::handlers;
use crate::sanitize;
use anyhow::Result;
use tracing::info;

use crate::client::AcmeClient;
use crate::outln;
use crate::types::{Identifier, Order};

use super::RunContext;

/// Places a new order for `ctx.domains` and returns the order and its URL.
///
/// Sends `ctx.profile` when set and the ARI `replaces` field (RFC 9773 §5) when
/// `ctx.ari_cert_id` is set (consuming it). Unless `--json` or `--silent` is
/// active, also prints the order URL, profile, and status.
///
/// If the CA advertises a profile list and `ctx.profile` is not in it, logs a
/// warning but still sends the order. If the CA answers `alreadyReplaced`, logs
/// a warning and retries once without `replaces`.
///
/// # Errors
///
/// Fails if any domain is not a valid DNS name or IP literal (including
/// unbalanced IPv6 brackets), or if a `newOrder` request fails: nonce fetch or
/// JWS signing, HTTP transport error, 4xx/5xx response, missing or invalid
/// `Location` header, or an unparseable order JSON body.
// NOT cancel-safe: new_order / new_order_replacing performs an HTTP
// newOrder request; cancellation can leave an orphan order on the CA side.
pub(super) async fn place(
    ctx: &mut RunContext<'_>,
    client: &mut AcmeClient,
) -> Result<(Order, url::Url)> {
    info!(
        "Step {}: Placing order",
        if ctx.pre_authorize { 3_i32 } else { 2_i32 }
    );

    let profile_owned = ctx.profile.map(String::from);
    // Validate profile against advertised list (draft-ietf-acme-profiles-01 §4)
    if let Some(name) = &profile_owned
        && let Some(available) = client.available_profiles()
        && !available.contains_key(name)
    {
        tracing::warn!(
            "Profile {name:?} is not advertised by the server (available: {})",
            handlers::advertised_profile_names(available)
        );
    }

    let ids: Vec<Identifier> = ctx
        .domains
        .iter()
        .map(|domain| Identifier::from_str_auto(domain))
        .collect::<Result<Vec<_>>>()?;

    let (order, order_url) = if let Some(cert_id) = ctx.ari_cert_id.take() {
        info!("Using ARI replaces field (certID: {cert_id})");
        let placed = client
            .new_order_replacing(ids.clone(), cert_id, profile_owned.clone())
            .await?;
        if let Some(created) = placed {
            created
        } else {
            // An earlier run got a replacement but could not save it. Without
            // this, every --ari run fails until the old certificate expires.
            tracing::warn!(
                "Ordering again without the ARI replaces field; \
                 the CA's ARI rate-limit exemption does not apply"
            );
            client.new_order(ids, profile_owned).await?
        }
    } else {
        client.new_order(ids, profile_owned).await?
    };

    if !ctx.json && !ctx.silent {
        outln!("Order URL:  {order_url}");
        if let Some(name) = &order.profile {
            outln!("Profile:    {}", sanitize::untrusted_inline(name));
        }
        outln!("Order status: {}", order.status);
    }

    Ok((order, order_url))
}
