//! Decide whether to issue a certificate, and claim the output files for it.
//!
//! Most runs find that no renewal is due, and they must not need the lock. So
//! a run looks at the files first without the lock. Once it knows that it must
//! issue a certificate, it takes the lock, and looks again if another run has
//! changed the files in the meantime.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};
use tokio::task;

use super::RunContext;
use super::key_backup;
use super::key_file::{self, KeyFile};
use super::renewal::{self, RenewalDecision};
use super::run_lock::{self, RunLock};
use crate::cli::{Cli, RunArgs};

/// The right to replace the output files.
pub(super) struct Claim {
    /// What to do with the key file.
    pub key_file: KeyFile,
    /// Keeps other runs away from the files.
    pub lock: RunLock,
}

/// The SHA-256 hash of the certificate, the key and the backup of the key, or
/// why there is none.
type Hashes = [Result<[u8; 32], ErrorKind>; 3];

/// What [`look`] found.
pub(super) struct Look {
    /// The files before anything else was read from them.
    hashes: Hashes,
    /// What this run may do with the files.
    state: State,
}

/// What a run may do with the output files, as far as it is known.
enum State {
    /// This, but it has no lock.
    Known(KeyFile),
    /// The lock was already needed to find out.
    Claimed(Claim),
    /// Unknown: another run is changing the files.
    Busy,
}

/// Look at the output files, and repair what an interrupted run left. Does not
/// contact the CA.
///
/// # Errors
///
/// Fails if this run may not replace the key, see [`key_file::check`], or if a
/// blocking task panics.
// NOT cancel-safe: see `key_file::check`.
pub(super) async fn look(cli: &Cli, args: &RunArgs) -> Result<Look> {
    let hashes = hash_files(args).await?;
    // The files of a run that is just saving them look like those of an
    // interrupted run, or like a wrong path. Only the lock tells.
    if !key_backup::exists(&args.key_output)
        && let Ok(key_file) = key_file::check(cli, args).await
    {
        let state = State::Known(key_file);
        return Ok(Look { hashes, state });
    }
    let state = match lock_files(args).await? {
        Some(lock) => State::Claimed(Claim {
            key_file: key_file::repair_and_check(cli, args).await?,
            lock,
        }),
        None => State::Busy,
    };
    Ok(Look { hashes, state })
}

/// Decide whether a certificate must be issued, and claim the files for it.
/// Returns `None` if nothing is due.
///
/// # Errors
///
/// Fails if another run holds the lock, if the files have changed since [`look`]
/// and this run may not replace the key any more, if [`renewal::check`] fails,
/// or if a blocking task panics.
///
/// # Panics
///
/// See [`renewal::check`].
// NOT cancel-safe: see `key_file::check`.
pub(super) async fn decide(
    ctx: &mut RunContext<'_>,
    args: &RunArgs,
    first_look: Look,
) -> Result<Option<Claim>> {
    if !is_due(ctx).await? {
        return Ok(None);
    }
    let known = match first_look.state {
        State::Claimed(claim) => return Ok(Some(claim)),
        State::Known(key_file) => Some(key_file),
        State::Busy => None,
    };
    let lock = lock_files(args)
        .await?
        .with_context(|| run_lock::busy(&args.key_output))?;
    if let Some(key_file) = known
        && hash_files(args).await? == first_look.hashes
    {
        return Ok(Some(Claim { key_file, lock }));
    }
    tracing::info!("Another run has changed the certificate or the key, checking again");
    let key_file = key_file::repair_and_check(ctx.cli, args).await?;
    Ok(is_due(ctx).await?.then_some(Claim { key_file, lock }))
}

/// Take the lock for the files that this run replaces, or return `None` if
/// another run holds it.
///
/// # Errors
///
/// Fails if [`key_file::reuses_key_file`] fails or a blocking task panics.
// cancel-safe: see `run_lock::acquire`.
async fn lock_files(args: &RunArgs) -> Result<Option<RunLock>> {
    let key = &args.key_output;
    if key_file::reuses_key_file(args).await? {
        let lock = run_lock::try_acquire_shared(key, &args.cert_output).await?;
        // Nobody can make a backup now. If there is one, it must be repaired,
        // and that can replace the key.
        if lock.is_none() || !key_backup::exists(key) {
            return Ok(lock);
        }
    }
    run_lock::try_acquire(key).await
}

/// Whether a certificate must be issued.
///
/// # Errors
///
/// Fails if [`renewal::check`] fails.
///
/// # Panics
///
/// See [`renewal::check`].
// cancel-safe: see `renewal::check`.
async fn is_due(ctx: &mut RunContext<'_>) -> Result<bool> {
    Ok(match renewal::check(ctx).await? {
        RenewalDecision::Skip => false,
        RenewalDecision::Reissue | RenewalDecision::Renew => true,
    })
}

/// Hash all files that [`key_file`] and [`renewal`] look at.
///
/// # Errors
///
/// Fails if the blocking task panics.
// cancel-safe: only reads.
async fn hash_files(args: &RunArgs) -> Result<Hashes> {
    let files = [
        args.cert_output.clone(),
        args.key_output.clone(),
        key_backup::path_for(&args.key_output),
    ];
    task::spawn_blocking(move || files.map(|path| hash(&path).map_err(|error| error.kind())))
        .await
        .context("hash task panicked")
}

/// Hash one file.
///
/// # Errors
///
/// Fails if it cannot be read or is not a regular file.
fn hash(path: &Path) -> io::Result<[u8; 32]> {
    // Reading from a pipe could wait forever.
    if !fs::metadata(path)?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let content = zeroize::Zeroizing::new(fs::read(path)?);
    Ok(Sha256::digest(content.as_slice()).into())
}
