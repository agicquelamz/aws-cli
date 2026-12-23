use super::*;
use crate::{Overrides, SymlinkMode};

// The only test in the crate that installs: the access is set once
// per process.
#[test]
fn a_second_install_succeeds_only_for_the_same_access() -> Result<(), crate::PolicyViolation> {
    let skip = LocalFs::default().with_policy(Overrides {
        symlinks: Some(SymlinkMode::Skip),
        ..Overrides::default()
    })?;
    assert!(install(skip.clone()).is_ok());
    assert!(install(skip.clone()).is_ok());
    assert_eq!(install(LocalFs::default()), Err(LocalFs::default()));
    assert_eq!(invocation(), &skip);
    Ok(())
}
