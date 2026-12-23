#![expect(clippy::unwrap_used, reason = "fixed parity fixtures and assertions")]
use super::*;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "s3-links-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn skip(root: &Path) -> LinkPolicy {
    LinkPolicy::from_flag(false, root)
}

#[test]
fn the_policy_roots_at_the_operand_without_its_separator() {
    let operand = std::env::temp_dir().join("dest");
    let mut separated = operand.clone().into_os_string();
    separated.push(std::path::MAIN_SEPARATOR_STR);
    assert_eq!(
        LinkPolicy::from_flag(false, Path::new(&separated)),
        LinkPolicy::Skip {
            root: operand.clone(),
            walk_test: LinkTest::Symlink,
        }
    );
    assert_eq!(LinkPolicy::from_flag(true, &operand), LinkPolicy::Follow);
    assert_eq!(LinkPolicy::default(), LinkPolicy::Follow);
    #[cfg(windows)]
    assert_eq!(
        LinkPolicy::from_flag(false, Path::new(r"\\server\share\dir\dest\")),
        LinkPolicy::Skip {
            root: PathBuf::from(r"\\server\share\dir\dest"),
            walk_test: LinkTest::Symlink,
        }
    );
}

#[test]
fn parents_stop_at_the_root_as_upstream_s_dirname_loop_does() {
    let root = std::env::temp_dir().join("dest");
    let destination = root.join("a").join("..").join("b").join("c.txt");
    assert_eq!(
        parents_below(&root, &destination),
        [
            root.join("a").join("..").join("b"),
            root.join("a").join(".."),
            root.join("a"),
        ]
    );
    assert_eq!(parents_below(&root, &root.join("c.txt")), [] as [&Path; 0]);
}

#[cfg(unix)]
#[test]
fn parents_stop_at_a_path_that_is_its_own_directory() {
    // `sync s3://bucket /` names `//key`, whose `dirname` stays `//`, which
    // never reaches the root `/`.
    assert_eq!(
        parents_below(Path::new("/"), Path::new("//a/b")),
        [Path::new("//a"), Path::new("//")]
    );
}

#[test]
fn only_a_destination_below_the_root_and_a_separator_is_checked() {
    let root = std::env::temp_dir().join("dest");
    let separator = std::path::MAIN_SEPARATOR_STR;
    let below = |rest: &str| {
        let mut path = root.clone().into_os_string();
        path.push(rest);
        lies_below(&root, Path::new(&path))
    };
    assert!(below(&format!("{separator}a")));
    assert!(below(separator));
    assert!(!below(""));
    assert!(!below("-sibling"));
    #[cfg(unix)]
    assert!(lies_below(Path::new("/"), Path::new("/a")));
}

#[test]
fn following_skips_nothing() {
    let directory = Directory::new();
    let missing = directory.0.join("missing").join("..").join("a.txt");
    let follow = LinkPolicy::from_flag(true, &directory.0);
    assert!(!follow.skips_download(&missing).unwrap());
    assert!(!follow.drops_root().unwrap() && !follow.drops_operand().unwrap());
    assert!(!follow.drops(&directory.0).unwrap());
}

#[test]
fn a_parent_reference_below_the_root_is_never_followed() {
    let directory = Directory::new();
    fs::create_dir(directory.0.join("plain")).unwrap();
    let policy = skip(&directory.0);
    for parts in [&["plain", "..", "a.txt"][..], &["missing", "..", "a.txt"]] {
        let destination = parts.iter().fold(directory.0.clone(), |p, c| p.join(c));
        assert!(policy.skips_download(&destination).unwrap(), "{parts:?}");
    }
    assert!(!policy.skips_download(&directory.0.join("..")).unwrap());
    assert!(
        !policy
            .skips_download(&directory.0.join("plain").join("a.txt"))
            .unwrap()
    );
    assert!(
        !policy
            .skips_download(&directory.0.join("absent").join("a.txt"))
            .unwrap()
    );
}

#[cfg(unix)]
#[test]
fn a_download_skips_a_link_at_or_below_the_root_and_follows_one_above_it() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    let outside = directory.0.join("outside");
    let dest = directory.0.join("dest");
    fs::create_dir_all(dest.join("a").join("b")).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("target.txt"), b"target").unwrap();
    symlink(&outside, dest.join("a").join("sub")).unwrap();
    symlink(outside.join("target.txt"), dest.join("link.txt")).unwrap();
    symlink(&dest, directory.0.join("dest-link")).unwrap();
    let policy = skip(&dest);
    assert!(policy.skips_download(&dest.join("link.txt")).unwrap());
    assert!(
        policy
            .skips_download(&dest.join("a").join("sub").join("x.txt"))
            .unwrap()
    );
    assert!(
        !policy
            .skips_download(&dest.join("a").join("b").join("x.txt"))
            .unwrap()
    );
    let through = directory.0.join("dest-link").join("x.txt");
    assert!(!skip(&through).skips_download(&through).unwrap());
    assert!(
        skip(&dest.join("link.txt"))
            .skips_download(&dest.join("link.txt"))
            .unwrap()
    );
    let linked = skip(&directory.0.join("dest-link"));
    assert!(
        linked
            .skips_download(&directory.0.join("elsewhere.txt"))
            .unwrap()
    );
    assert!(
        linked
            .skips_download(&directory.0.join("dest-link").join("x.txt"))
            .unwrap()
    );
}

#[cfg(unix)]
#[test]
fn a_walk_drops_links_and_a_root_that_links_to_a_directory() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    let real = directory.0.join("real");
    fs::create_dir(&real).unwrap();
    fs::write(directory.0.join("file.txt"), b"file").unwrap();
    symlink(&real, directory.0.join("dir-link")).unwrap();
    symlink(directory.0.join("file.txt"), directory.0.join("file-link")).unwrap();
    symlink(directory.0.join("absent"), directory.0.join("broken")).unwrap();
    let policy = skip(&real);
    for name in ["dir-link", "file-link", "broken"] {
        assert!(policy.drops(&directory.0.join(name)).unwrap(), "{name}");
    }
    assert!(!policy.drops(&real).unwrap() && !policy.drops(&directory.0.join("file.txt")).unwrap());
    assert!(!policy.drops_root().unwrap() && !policy.drops_operand().unwrap());
    assert!(skip(&directory.0.join("dir-link")).drops_root().unwrap());
    for name in ["file-link", "broken"] {
        let policy = skip(&directory.0.join(name));
        assert!(
            !policy.drops_root().unwrap() && policy.drops_operand().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn the_mode_is_a_ceiling_the_flag_only_narrows() {
    let operand = std::env::temp_dir().join("dest");
    let root = operand.clone();
    // A mode the environment opted in to counts junctions in its walks.
    let skip = |walk_test| LinkPolicy::Skip {
        root: root.clone(),
        walk_test,
    };
    let decide = |mode, skip_kept| LinkPolicy::Decide {
        root: root.clone(),
        mode,
        skip_kept,
        walk_test: LinkTest::Redirect,
    };
    let expected = |mode| match mode {
        SymlinkMode::Follow => LinkPolicy::Follow,
        SymlinkMode::Skip => skip(LinkTest::Redirect),
        mode => decide(mode, false),
    };
    for mode in SymlinkMode::ALL {
        // The flag binds to true when absent: the mode stands as it is.
        assert_eq!(
            LinkPolicy::from_flag_and_mode(true, mode, &operand),
            expected(mode),
            "{mode:?}"
        );
        // `--no-follow-symlinks` narrows to `skip`, but for `error`,
        // which `skip` would loosen: it leaves out every link `error`
        // keeps. Alone, it counts symbolic links only, as upstream does.
        let narrowed = match mode {
            SymlinkMode::Follow => skip(LinkTest::Symlink),
            SymlinkMode::Error => decide(mode, true),
            _ => skip(LinkTest::Redirect),
        };
        assert_eq!(
            LinkPolicy::from_flag_and_mode(false, mode, &operand),
            narrowed,
            "{mode:?}"
        );
    }
}

#[test]
fn only_an_opted_in_mode_counts_junctions_in_its_walks() {
    let operand = std::env::temp_dir().join("dest");
    let walk_test =
        |follow, mode| LinkPolicy::from_flag_and_mode(follow, mode, &operand).walk_test();
    assert_eq!(walk_test(true, SymlinkMode::Follow), LinkTest::Symlink);
    assert_eq!(walk_test(false, SymlinkMode::Follow), LinkTest::Symlink);
    assert_eq!(
        LinkPolicy::from_flag(false, &operand).walk_test(),
        LinkTest::Symlink
    );
    for mode in SymlinkMode::ALL.into_iter().skip(1) {
        assert_eq!(walk_test(true, mode), LinkTest::Redirect, "{mode:?}");
        assert_eq!(walk_test(false, mode), LinkTest::Redirect, "{mode:?}");
    }
}

/// A folder with a file and a folder inside it, an outside file and
/// folder, and links of every kind from inside it.
#[cfg(unix)]
struct Layout {
    _directory: Directory,
    root: PathBuf,
    outside: PathBuf,
}
#[cfg(unix)]
impl Layout {
    fn new() -> Self {
        use std::os::unix::fs::symlink;
        let directory = Directory::new();
        let root = directory.0.join("root");
        let outside = directory.0.join("outside");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(outside.join("folder")).unwrap();
        fs::write(root.join("file.txt"), b"in").unwrap();
        fs::write(outside.join("secret.txt"), b"out").unwrap();
        symlink(root.join("file.txt"), root.join("in-file")).unwrap();
        symlink(root.join("sub"), root.join("in-folder")).unwrap();
        symlink(outside.join("secret.txt"), root.join("out-file")).unwrap();
        symlink(outside.join("folder"), root.join("out-folder")).unwrap();
        symlink(directory.0.join("absent"), root.join("broken")).unwrap();
        symlink(&root, root.join("sub").join("loop")).unwrap();
        Self {
            _directory: directory,
            root,
            outside,
        }
    }
    fn policy(&self, mode: SymlinkMode) -> LinkPolicy {
        LinkPolicy::from_flag_and_mode(true, mode, &self.root)
    }
    fn dropped(&self, mode: SymlinkMode) -> Vec<&'static str> {
        let policy = self.policy(mode);
        let names = [
            "file.txt",
            "sub",
            "in-file",
            "in-folder",
            "out-file",
            "out-folder",
            "broken",
            "sub/loop",
        ];
        names
            .into_iter()
            .filter(|name| policy.drops(&self.root.join(name)).unwrap())
            .collect()
    }
}

#[cfg(unix)]
#[test]
fn follow_files_never_enters_a_linked_folder() {
    let layout = Layout::new();
    let mode = SymlinkMode::FollowFiles;
    assert_eq!(
        layout.dropped(mode),
        ["in-folder", "out-folder", "sub/loop"]
    );
    let policy = layout.policy(mode);
    assert!(!policy.drops_root().unwrap());
    let linked_root = layout.policy_for(mode, "in-folder");
    assert!(linked_root.drops_root().unwrap());
    assert!(!layout.policy_for(mode, "out-file").drops_operand().unwrap());
    assert!(
        layout
            .policy_for(mode, "in-folder")
            .drops_operand()
            .unwrap()
    );
}

#[cfg(unix)]
#[test]
fn within_root_follows_only_the_links_that_stay_inside() {
    let layout = Layout::new();
    let mode = SymlinkMode::WithinRoot;
    assert_eq!(
        layout.dropped(mode),
        ["out-file", "out-folder", "broken", "sub/loop"]
    );
    // A single upload is judged from itself: a link to a file stays inside
    // its own root, and only a broken one is left out.
    assert!(!layout.policy_for(mode, "out-file").drops_operand().unwrap());
    assert!(layout.policy_for(mode, "broken").drops_operand().unwrap());
    assert!(!layout.policy_for(mode, "out-folder").drops_root().unwrap());
}

#[cfg(unix)]
#[test]
fn error_fails_on_a_link_that_escapes_or_is_broken() {
    let layout = Layout::new();
    let policy = layout.policy(SymlinkMode::Error);
    for name in ["file.txt", "sub", "in-file", "in-folder"] {
        assert!(!policy.drops(&layout.root.join(name)).unwrap(), "{name}");
    }
    assert!(policy.drops(&layout.root.join("sub/loop")).unwrap());
    for name in ["out-file", "out-folder", "broken"] {
        let error = policy.drops(&layout.root.join(name)).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with(&layout.root.join(name).display().to_string()),
            "{error}"
        );
        assert!(error.to_string().contains("which is outside"), "{error}");
    }
    let operand = layout.policy_for(SymlinkMode::Error, "broken");
    assert!(operand.drops_operand().is_err());
    assert!(!policy.drops_root().unwrap());
}

#[cfg(unix)]
#[test]
fn no_follow_symlinks_leaves_out_every_link_in_every_mode() {
    let layout = Layout::new();
    let narrowed = |mode| LinkPolicy::from_flag_and_mode(false, mode, &layout.root);
    for mode in [
        SymlinkMode::Follow,
        SymlinkMode::FollowFiles,
        SymlinkMode::WithinRoot,
        SymlinkMode::Skip,
    ] {
        let policy = narrowed(mode);
        assert!(
            policy.drops(&layout.root.join("in-file")).unwrap(),
            "{mode:?}"
        );
        assert!(!policy.drops(&layout.root.join("file.txt")).unwrap());
    }
}

#[cfg(unix)]
#[test]
fn no_follow_symlinks_under_error_leaves_out_inside_links_and_fails_on_the_rest() {
    let layout = Layout::new();
    let error = LinkPolicy::from_flag_and_mode(false, SymlinkMode::Error, &layout.root);
    let path = |name: &str| layout.root.join(name);
    for name in ["in-file", "in-folder"] {
        assert!(error.drops(&path(name)).unwrap(), "{name}");
        assert!(error.skips_download(&path(name)).unwrap(), "{name}");
    }
    assert!(error.skips_download(&path("in-folder/x.txt")).unwrap());
    assert!(!error.drops(&path("file.txt")).unwrap());
    assert!(!error.skips_download(&path("sub/x.txt")).unwrap());
    for name in ["out-file", "out-folder", "broken"] {
        assert!(error.drops(&path(name)).is_err(), "{name}");
        assert!(error.skips_download(&path(name)).is_err(), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn no_follow_symlinks_under_error_leaves_out_a_linked_operand() {
    let layout = Layout::new();
    let path = |name: &str| layout.root.join(name);
    // A link named as the operand is left out, as `skip` leaves it out.
    let operand = LinkPolicy::from_flag_and_mode(false, SymlinkMode::Error, &path("in-file"));
    assert!(operand.drops_operand().unwrap());
    let folder = LinkPolicy::from_flag_and_mode(false, SymlinkMode::Error, &path("in-folder"));
    assert!(folder.drops_root().unwrap());
}

#[cfg(unix)]
#[test]
fn a_within_root_download_follows_only_the_links_that_stay_inside() {
    let layout = Layout::new();
    let within = layout.policy(SymlinkMode::WithinRoot);
    let skips = |name: &str| within.skips_download(&layout.root.join(name)).unwrap();
    assert!(!skips("in-folder/x.txt"));
    assert!(skips("out-folder/x.txt"));
    assert!(!skips("in-file"));
    assert!(skips("out-file"));
    assert!(skips("broken"));
    assert!(skips("sub/../x.txt"));
}

#[cfg(unix)]
#[test]
fn a_follow_files_download_never_goes_through_a_linked_folder() {
    let layout = Layout::new();
    let files = layout.policy(SymlinkMode::FollowFiles);
    let skips = |name: &str| files.skips_download(&layout.root.join(name)).unwrap();
    assert!(skips("in-folder/x.txt"));
    assert!(!skips("out-file"));
}

#[cfg(unix)]
#[test]
fn an_error_download_fails_on_a_link_that_escapes() {
    let layout = Layout::new();
    let error = layout.policy(SymlinkMode::Error);
    let skips = |name: &str| error.skips_download(&layout.root.join(name));
    assert!(!skips("in-folder/x.txt").unwrap());
    assert!(skips("out-folder/x.txt").is_err());
    assert!(skips("broken").is_err());
    // Outside the root nothing is checked.
    let elsewhere = layout.outside.join("x.txt");
    assert!(!error.skips_download(&elsewhere).unwrap());
}

#[cfg(unix)]
impl Layout {
    fn policy_for(&self, mode: SymlinkMode, name: &str) -> LinkPolicy {
        LinkPolicy::from_flag_and_mode(true, mode, &self.root.join(name))
    }
}
