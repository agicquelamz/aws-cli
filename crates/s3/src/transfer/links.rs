use localfs::{LinkQuery, LinkTest, PolicyViolation, SymlinkMode};
use std::path::{Path, PathBuf};

/// What a transfer does with the links it meets: upstream's
/// `follow_symlinks`, narrowed by the invocation's `AWS_CLI_FILE_SYMLINKS`
/// mode.
///
/// The environment variable sets a ceiling and a command flag can only
/// narrow it. `--follow-symlinks` binds to true when absent, so it cannot
/// be told from an explicit one and never loosens the mode;
/// `--no-follow-symlinks` leaves out every link, and under `error` still
/// fails on one `error` refuses (see [`LinkPolicy::from_flag_and_mode`]).
///
/// A link named as the operand itself is judged against itself as the
/// root, so it resolves inside it and every mode but `skip` follows it.
/// The exception is a link to a folder under `follow-files`. A broken
/// operand never reaches the policy: the command reports it as a path that
/// does not exist. See [`localfs::SYMLINKS_ENV_VAR`] and
/// [`LinkPolicy::drops_operand`].
///
/// A walk's link test is upstream's `os.path.islink`, symbolic links only,
/// unless `AWS_CLI_FILE_SYMLINKS` opted in to a mode: then a junction is a
/// link too, as the Python layer's opt-in modes judge it, so `within-root`
/// and `error` cannot follow one out of the root on Windows. The checks on
/// the way to a download, and before a delete, count junctions in every
/// mode, as upstream's `_is_unfollowable_link` does.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum LinkPolicy {
    /// Follow every link, upstream's default and `--follow-symlinks`.
    #[default]
    Follow,
    /// `--no-follow-symlinks`, checked from the local operand.
    ///
    /// A walk names no link it lists, and nothing from a root that is a
    /// link to a directory; a single upload of a link names nothing. A
    /// download is skipped when its destination is a link or goes through
    /// one, from `root` down. A link above `root` is followed.
    Skip {
        /// The local operand as `abspath` spells it, which both of upstream's
        /// checks start from: no separator ends it but the filesystem root's.
        root: PathBuf,
        /// What a walk counts as a link ([`LinkPolicy::walk_test`]).
        walk_test: LinkTest,
    },
    /// `follow-files`, `within-root` or `error`: localfs's link decision
    /// ([`localfs::LocalFs::link_decision`]) judges each link from the same
    /// operand, at the places `Skip` checks one, as the Python layer's s3
    /// listing and download checks do.
    ///
    /// `follow-files` leaves out a link to a folder; `within-root` leaves out
    /// a link that resolves outside `root`, or is broken; `error` fails the
    /// command on either. A link to the folder being listed, or to one of its
    /// parents, is left out as a loop in every one of them.
    Decide {
        root: PathBuf,
        /// `FollowFiles`, `WithinRoot` or `Error`.
        mode: SymlinkMode,
        /// Also leave out every link `mode` keeps: `--no-follow-symlinks`
        /// under `error`, which still fails on a link `error` refuses.
        skip_kept: bool,
        /// What a walk counts as a link ([`LinkPolicy::walk_test`]).
        walk_test: LinkTest,
    },
}
impl LinkPolicy {
    /// The policy `--follow-symlinks` chooses for the local operand `operand`.
    ///
    /// The operand is absolute, as the command normalized it; a separator
    /// after it is dropped.
    pub fn from_flag(follow_symlinks: bool, operand: &Path) -> Self {
        let mode = if follow_symlinks {
            SymlinkMode::Follow
        } else {
            SymlinkMode::Skip
        };
        Self::for_mode(mode, operand, LinkTest::Symlink)
    }
    /// The policy for `--follow-symlinks` and the invocation's
    /// `AWS_CLI_FILE_SYMLINKS` mode.
    ///
    /// The mode is the ceiling. The flag binds to true when absent, so it
    /// cannot be told from an explicit `--follow-symlinks` and keeps the
    /// mode as it is. `--no-follow-symlinks` leaves out every link: every
    /// mode narrows to `skip`, but for `error`, which `skip` would loosen
    /// ([`SymlinkMode::tightens`]): it leaves out the links `error` follows
    /// and still fails on the others.
    ///
    /// Any mode but `follow` is one `AWS_CLI_FILE_SYMLINKS` opted in to,
    /// whose walks count junctions as links ([`LinkPolicy::walk_test`]);
    /// unset, the mode is `follow`, and `--no-follow-symlinks` counts
    /// symbolic links only, as upstream does.
    pub fn from_flag_and_mode(follow_symlinks: bool, mode: SymlinkMode, operand: &Path) -> Self {
        let walk_test = if mode == SymlinkMode::Follow {
            LinkTest::Symlink
        } else {
            LinkTest::Redirect
        };
        match (follow_symlinks, mode) {
            (true, mode) => Self::for_mode(mode, operand, walk_test),
            (false, SymlinkMode::Error) => Self::Decide {
                root: crate::local_path::absolute_path(Path::new(""), operand),
                mode,
                skip_kept: true,
                walk_test,
            },
            (false, _) => Self::for_mode(SymlinkMode::Skip, operand, walk_test),
        }
    }
    fn for_mode(mode: SymlinkMode, operand: &Path, walk_test: LinkTest) -> Self {
        let root = || crate::local_path::absolute_path(Path::new(""), operand);
        match mode {
            SymlinkMode::Follow => Self::Follow,
            SymlinkMode::Skip => Self::Skip {
                root: root(),
                walk_test,
            },
            SymlinkMode::FollowFiles | SymlinkMode::WithinRoot | SymlinkMode::Error => {
                Self::Decide {
                    root: root(),
                    mode,
                    skip_kept: false,
                    walk_test,
                }
            }
        }
    }
    /// What a walk counts as a link: symbolic links only (`os.path.islink`)
    /// by default and under `--no-follow-symlinks` alone, and junctions too
    /// under a mode `AWS_CLI_FILE_SYMLINKS` opted in to. The same on Unix.
    pub fn walk_test(&self) -> LinkTest {
        match self {
            Self::Follow => LinkTest::Symlink,
            Self::Skip { walk_test, .. } | Self::Decide { walk_test, .. } => *walk_test,
        }
    }
    /// Whether a walk leaves out a link back to a folder it is inside:
    /// only under [`LinkPolicy::Decide`], whose modes are meant to be safer
    /// than `follow`, which upstream lets loop until the OS refuses.
    pub fn cuts_link_cycles(&self) -> bool {
        matches!(self, Self::Decide { .. })
    }
    /// Whether a walk drops the entry it listed at `path`.
    ///
    /// # Errors
    /// `error` mode met a link that escapes the operand, or a broken link.
    pub fn drops(&self, path: &Path) -> Result<bool, PolicyViolation> {
        match self {
            Self::Follow => Ok(false),
            Self::Skip { walk_test, .. } => Ok(is_walk_link(path, *walk_test)),
            Self::Decide {
                root,
                mode,
                skip_kept,
                walk_test,
            } => walk_drops(path, root, *mode, *skip_kept, *walk_test),
        }
    }
    /// Whether a single upload drops its source, the operand.
    ///
    /// Judged from the operand itself, a link to a file resolves inside its
    /// own root: only `skip` and `follow-files` (for a link to a folder)
    /// leave it out. The command reports a broken operand as missing before
    /// it asks, so a broken link here comes only from a caller that does
    /// not check first.
    ///
    /// # Errors
    /// `error` mode met a broken link.
    pub fn drops_operand(&self) -> Result<bool, PolicyViolation> {
        match self {
            Self::Follow => Ok(false),
            Self::Skip { root, walk_test } => Ok(is_walk_link(root, *walk_test)),
            Self::Decide {
                root,
                mode,
                skip_kept,
                walk_test,
            } => walk_drops(root, root, *mode, *skip_kept, *walk_test),
        }
    }
    /// Whether a walk names nothing from its root, a link to a directory.
    ///
    /// Upstream drops the separator its root ends in for the check only
    /// once that root is a directory, so a link to anything else is walked,
    /// and fails, as a followed one is.
    ///
    /// # Errors
    /// As [`LinkPolicy::drops`], which a root that is a directory never
    /// meets: it resolves inside itself.
    pub fn drops_root(&self) -> Result<bool, PolicyViolation> {
        match self {
            Self::Follow => Ok(false),
            Self::Skip { root, walk_test } => {
                Ok(is_directory(root) && is_walk_link(root, *walk_test))
            }
            Self::Decide {
                root,
                mode,
                skip_kept,
                walk_test,
            } => Ok(is_directory(root)
                && is_walk_link(root, *walk_test)
                && walk_drops(root, root, *mode, *skip_kept, *walk_test)?),
        }
    }
    /// Whether a download to `destination` would follow a link it skips.
    ///
    /// This is upstream's `_find_link_in_dest_path`. The root is checked,
    /// then each directory below it on the way to `destination`, outermost
    /// first, then `destination`, so each path is examined only through
    /// paths that are not links. A parent reference below the root is never
    /// followed: no check can resolve one through a directory the download
    /// has yet to create. Nothing outside the root is checked. Under
    /// [`LinkPolicy::Decide`] a link is skipped only when the link decision
    /// leaves it out.
    ///
    /// # Errors
    /// `error` mode met a link that escapes the operand, or a broken link.
    pub fn skips_download(&self, destination: &Path) -> Result<bool, PolicyViolation> {
        let root = match self {
            Self::Follow => return Ok(false),
            Self::Skip { root, .. } | Self::Decide { root, .. } => root,
        };
        if self.download_skips_link(root)? {
            return Ok(true);
        }
        if !lies_below(root, destination) {
            return Ok(false);
        }
        for parent in parents_below(root, destination).iter().rev() {
            if crate::local_path::file_name(parent.as_os_str()) == b".."
                || self.download_skips_link(parent)?
            {
                return Ok(true);
            }
        }
        self.download_skips_link(destination)
    }
    /// Whether a sync download's `--delete` keeps `path`, a file only its
    /// destination listing names, because removing it would go through a
    /// link to a folder below the root.
    ///
    /// Under [`LinkPolicy::Decide`] the listing follows a link that stays
    /// inside the root, so `dir/alias -> dir/real` lists `real/f` twice; S3
    /// pairs one spelling, and removing the other, `alias/f`, would remove
    /// the file S3 still has. Upstream removes through such a link, and
    /// `follow` still does; `skip` lists no link to go through. A link
    /// named as `path` itself is removed, which leaves its target alone.
    pub fn keeps_deleted_through_link(&self, path: &Path) -> bool {
        let Self::Decide { root, .. } = self else {
            return false;
        };
        lies_below(root, path)
            && parents_below(root, path)
                .iter()
                .any(|parent| is_link(parent))
    }
    /// Whether a sync download's `--delete` waits for the whole listing and
    /// keeps a file that is the one a paired entry names under another
    /// spelling: only under [`LinkPolicy::Decide`].
    ///
    /// There `dir/alias -> dir/real` lists `alias/f` and `real/f`. When S3
    /// holds `alias/f` only, `real/f` is destination-only, and removing it
    /// would remove the file `alias/f` was paired with. Upstream removes
    /// it, and `follow` and `--no-follow-symlinks` still do.
    pub fn keeps_aliased_deletes(&self) -> bool {
        matches!(self, Self::Decide { .. })
    }
    /// Whether a download leaves out the link at `path`, a step on its way:
    /// s3handler's `_is_unfollowable_link`, whose link test counts
    /// junctions.
    fn download_skips_link(&self, path: &Path) -> Result<bool, PolicyViolation> {
        match self {
            Self::Follow => Ok(false),
            Self::Skip { .. } => Ok(is_link(path)),
            Self::Decide {
                root,
                mode,
                skip_kept,
                ..
            } => {
                let query = query(*mode, LinkTest::Redirect, None);
                decides_to_drop(path, root, query, *skip_kept)
            }
        }
    }
}

/// Whether a walk (or a single upload) leaves out the link at `path`, as
/// upstream's file generator asks: links only, and a link to the folder
/// being listed or a parent of it is a loop.
fn walk_drops(
    path: &Path,
    root: &Path,
    mode: SymlinkMode,
    skip_kept: bool,
    walk_test: LinkTest,
) -> Result<bool, PolicyViolation> {
    let listed = crate::local_path::dir_name(path);
    let query = query(mode, walk_test, Some(listed));
    decides_to_drop(path, root, query, skip_kept)
}

fn query(mode: SymlinkMode, test: LinkTest, current_dir: Option<&Path>) -> LinkQuery<'_> {
    LinkQuery {
        mode: Some(mode),
        test,
        current_dir,
    }
}

/// Whether localfs's link decision for `query` leaves out the link at
/// `path`, judged from `root`; a path that is no link is kept. With
/// `skip_kept`, a link the decision keeps is left out too, once the
/// decision has had the chance to fail.
fn decides_to_drop(
    path: &Path,
    root: &Path,
    query: LinkQuery<'_>,
    skip_kept: bool,
) -> Result<bool, PolicyViolation> {
    let fs = localfs::invocation();
    let test = query.test;
    let dropped = fs.link_decision(path, root, query)?.is_some();
    Ok(dropped || (skip_kept && fs.is_link(path, test)))
}

/// Whether a walk counts `path` as a link under `test`: `os.path.islink`
/// for [`LinkTest::Symlink`], where on Windows a junction is no link.
///
/// A path that cannot be examined is none.
fn is_walk_link(path: &Path, test: LinkTest) -> bool {
    localfs::invocation().is_link(path, test)
}

/// Whether `path` redirects elsewhere, as s3handler's `is_link` decides.
///
/// A path that cannot be examined is none. On Windows that is a symbolic
/// link or a junction, the redirect a process without privileges can make.
fn is_link(path: &Path) -> bool {
    localfs::invocation().is_link(path, LinkTest::Redirect)
}

fn is_directory(path: &Path) -> bool {
    localfs::invocation().is_dir(path)
}

fn lies_below(root: &Path, destination: &Path) -> bool {
    let root = root.as_os_str().as_encoded_bytes();
    let separator = std::path::MAIN_SEPARATOR_STR.as_bytes();
    destination
        .as_os_str()
        .as_encoded_bytes()
        .strip_prefix(root)
        .is_some_and(|rest| root.ends_with(separator) || rest.starts_with(separator))
}

fn parents_below<'a>(root: &Path, destination: &'a Path) -> Vec<&'a Path> {
    let mut parents = Vec::new();
    let mut path = crate::local_path::dir_name(destination);
    while path.as_os_str() != root.as_os_str() {
        parents.push(path);
        let parent = crate::local_path::dir_name(path);
        if parent.as_os_str() == path.as_os_str() {
            break;
        }
        path = parent;
    }
    parents
}

#[cfg(test)]
mod tests;
