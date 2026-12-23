//! The invocation's file access, for code that has no seam to receive it.
use crate::fs::LocalFs;
use std::sync::OnceLock;

static INVOCATION: OnceLock<LocalFs> = OnceLock::new();
static DEFAULT: LocalFs = LocalFs::DEFAULT;

/// Sets the invocation's file access, once, before any command runs.
///
/// The binary installs the bootstrap policy here as soon as it has read the
/// environment. Code deep below a command (credential providers, install
/// data, system tables) reads it with [`invocation`], as Python's
/// `get_localfs(session)` reads the session component.
///
/// Installing the same access again is no change and succeeds. A
/// different one is refused rather than silently ignored, so a caller
/// never runs believing a policy is in force when the first one is.
///
/// # Errors
/// Different access was already installed; the given one is handed back.
pub fn install(fs: LocalFs) -> Result<(), LocalFs> {
    match INVOCATION.set(fs) {
        Err(fs) if INVOCATION.get() == Some(&fs) => Ok(()),
        result => result,
    }
}

/// The invocation's file access, or the default policy when nothing was
/// installed (unit tests, and reads made before the environment is read).
///
/// The binary installs the bootstrap access before it reads any file, so
/// that window holds no file access; code that reads before then gets the
/// default policy, which follows every link.
pub fn invocation() -> &'static LocalFs {
    INVOCATION.get().unwrap_or(&DEFAULT)
}

#[cfg(test)]
mod tests;
