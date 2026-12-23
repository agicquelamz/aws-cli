use super::*;
use std::ffi::OsString;

#[test]
fn normalize_matches_normpath() {
    assert_eq!(normalize(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
    assert_eq!(normalize(Path::new("/../a")), PathBuf::from("/a"));
    assert_eq!(normalize(Path::new("a/../..")), PathBuf::from(".."));
    assert_eq!(normalize(Path::new("")), PathBuf::from("."));
}

#[test]
fn absolute_joins_the_working_folder() -> std::io::Result<()> {
    let cwd = std::env::current_dir()?;
    assert_eq!(absolute(Path::new("x/../y")), cwd.join("y"));
    assert_eq!(absolute(Path::new("/z")), PathBuf::from("/z"));
    Ok(())
}

#[test]
fn within_compares_whole_components() {
    assert!(is_within(Path::new("/a/b"), Path::new("/a")));
    assert!(is_within(Path::new("/a"), Path::new("/a")));
    assert!(is_within(Path::new("/a/b"), Path::new("/a/")));
    assert!(!is_within(Path::new("/ab"), Path::new("/a")));
    assert!(is_within(Path::new("/x"), Path::new("/")));
}

#[test]
fn realpath_keeps_a_missing_tail() -> std::io::Result<()> {
    let base = std::fs::canonicalize(std::env::temp_dir())?;
    let missing = base.join("localfs-surely-missing/a/../b");
    assert_eq!(realpath(&missing), base.join("localfs-surely-missing/b"));
    Ok(())
}

#[test]
fn expand_user_matches_expanduser() {
    let home = Some(OsStr::new("/home/u/"));
    assert_eq!(
        expand_user(OsStr::new("~/x"), home),
        OsString::from("/home/u/x")
    );
    assert_eq!(
        expand_user(OsStr::new("~"), home),
        OsString::from("/home/u")
    );
    assert_eq!(
        expand_user(OsStr::new("~other/x"), home),
        OsString::from("~other/x")
    );
    assert_eq!(expand_user(OsStr::new("a/~"), home), OsString::from("a/~"));
    assert_eq!(expand_user(OsStr::new("~/x"), None), OsString::from("~/x"));
    assert_eq!(
        expand_user(OsStr::new("~"), Some(OsStr::new("/"))),
        OsString::from("/")
    );
}

#[test]
fn expand_vars_matches_expandvars() {
    let var = |name: &str| (name == "A").then(|| OsString::from("one"));
    let expand = |value: &str| expand_vars(OsStr::new(value), &var);
    assert_eq!(expand("$A/${A}"), OsString::from("one/one"));
    assert_eq!(expand("$B/${B}"), OsString::from("$B/${B}"));
    assert_eq!(expand("cost$"), OsString::from("cost$"));
    assert_eq!(expand("${A"), OsString::from("${A"));
    assert_eq!(expand("x$A_y"), OsString::from("x$A_y"));
}

#[test]
fn realpath_resolves_a_dangling_link() -> std::io::Result<()> {
    let scratch = crate::testing::Scratch::new()?;
    let root = scratch.dir("root")?;
    let outside = scratch.dir("outside")?;
    let dangling = scratch.link("root/x", &outside.join("new"))?;
    assert_eq!(realpath(&dangling), outside.join("new"));
    assert_eq!(
        realpath(&dangling.join("deeper")),
        outside.join("new/deeper")
    );
    let relative = scratch.link("root/up", Path::new("../outside/later"))?;
    assert_eq!(realpath(&relative), outside.join("later"));
    assert!(!is_within(&realpath(&dangling), &realpath(&root)));
    Ok(())
}

#[test]
fn realpath_resolves_a_link_before_the_parent_reference_after_it() -> std::io::Result<()> {
    let scratch = crate::testing::Scratch::new()?;
    let deep = scratch.dir("a/b")?;
    let link = scratch.link("l", &deep)?;
    // `l/..` is `a`, not the scratch folder `l` sits in.
    assert_eq!(
        realpath(&link.join("../missing")),
        scratch.path("a/missing")
    );
    Ok(())
}

#[test]
fn realpath_stops_at_a_link_loop() -> std::io::Result<()> {
    let scratch = crate::testing::Scratch::new()?;
    let first = scratch.link("first", &scratch.path("second"))?;
    scratch.link("second", &first)?;
    let resolved = realpath(&first.join("tail"));
    assert!(resolved.ends_with("tail"), "{}", resolved.display());
    assert!(
        resolved.starts_with(scratch.root()),
        "{}",
        resolved.display()
    );
    Ok(())
}

#[test]
fn resolve_reports_a_chain_longer_than_the_hop_limit() -> std::io::Result<()> {
    let scratch = crate::testing::Scratch::new()?;
    scratch.dir("root")?;
    let mut target = scratch.file("outside.txt", "x")?;
    for hop in (0..45).rev() {
        target = scratch.link(&format!("root/link{hop}"), &target)?;
    }
    assert_eq!(resolve(&target), None);
    assert_eq!(resolve(&target.join("tail")), None);
    assert!(!resolves_within(&target, [scratch.path("root").as_path()]));
    assert!(!resolves_within(&target, [scratch.root()]));
    // A chain within the limit resolves to where it leads.
    let short = scratch.path("root/link40");
    assert_eq!(
        resolve(&short),
        Some(realpath(&scratch.path("outside.txt")))
    );
    Ok(())
}
