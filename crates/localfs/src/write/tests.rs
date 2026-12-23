use super::*;
use crate::Overrides;
#[cfg(unix)]
use crate::PolicyViolation;
use crate::testing::{Scratch, TestResult};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
fn links(mode: LinkAtWriteTarget) -> Result<LocalFs, PolicyViolation> {
    LocalFs::default().with_policy(Overrides {
        link_at_write_target: Some(mode),
        ..Overrides::default()
    })
}
#[cfg(unix)]
fn mode_of(path: &Path) -> io::Result<u32> {
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
}
fn write(fs: &LocalFs, path: &Path, options: WriteOptions, text: &str) -> io::Result<()> {
    let mut writer = fs.open_write(path, options)?;
    writer.write_all(text.as_bytes())?;
    writer.commit()
}

#[test]
fn the_default_write_is_file_create() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.file("a.txt", "old contents")?;
    write(&LocalFs::default(), &path, WriteOptions::default(), "new")?;
    assert_eq!(std::fs::read_to_string(&path)?, "new");
    let missing = scratch.path("no/such/folder/a.txt");
    let ours = LocalFs::default()
        .open_write(&missing, WriteOptions::default())
        .err()
        .ok_or("opened")?;
    let theirs = File::create(&missing).err().ok_or("opened")?;
    assert_eq!(ours.to_string(), theirs.to_string());
    Ok(())
}

#[cfg(unix)]
#[test]
fn secret_and_explicit_modes_apply_at_creation() -> TestResult {
    let scratch = Scratch::new()?;
    let secret = scratch.path("deep/secret.txt");
    let options = WriteOptions {
        secret: true,
        create_parents: true,
        ..WriteOptions::default()
    };
    write(&LocalFs::default(), &secret, options, "s")?;
    assert_eq!(mode_of(&secret)?, 0o600);
    assert_eq!(mode_of(&scratch.path("deep"))? & 0o077, 0);
    let explicit = scratch.path("explicit.txt");
    write(
        &LocalFs::default(),
        &explicit,
        WriteOptions {
            mode: Some(0o640),
            ..WriteOptions::default()
        },
        "e",
    )?;
    assert_eq!(mode_of(&explicit)? & !0o640, 0);
    Ok(())
}

#[test]
fn append_exclusive_and_no_truncate_open_as_asked() -> TestResult {
    let scratch = Scratch::new()?;
    let fs = LocalFs::default();
    let path = scratch.file("log.txt", "one\n")?;
    write(
        &fs,
        &path,
        WriteOptions {
            append: true,
            ..WriteOptions::default()
        },
        "two\n",
    )?;
    assert_eq!(std::fs::read_to_string(&path)?, "one\ntwo\n");
    write(
        &fs,
        &path,
        WriteOptions {
            truncate: false,
            ..WriteOptions::default()
        },
        "ONE",
    )?;
    assert_eq!(std::fs::read_to_string(&path)?, "ONE\ntwo\n");
    let exclusive = WriteOptions {
        exclusive: true,
        ..WriteOptions::default()
    };
    let error = fs.open_write(&path, exclusive).err().ok_or("opened")?;
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    Ok(())
}

#[cfg(unix)]
#[test]
fn exclusive_refuses_a_dangling_link() -> TestResult {
    let scratch = Scratch::new()?;
    let link = scratch.link("dangling", &scratch.path("target"))?;
    let exclusive = WriteOptions {
        exclusive: true,
        ..WriteOptions::default()
    };
    let error = LocalFs::default()
        .open_write(&link, exclusive)
        .err()
        .ok_or("opened")?;
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert!(!scratch.path("target").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_link_at_the_target_is_written_through_replaced_or_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let target = scratch.file("target.txt", "target")?;
    let link = scratch.link("link.txt", &target)?;
    write(
        &LocalFs::default(),
        &link,
        WriteOptions::default(),
        "through",
    )?;
    assert_eq!(std::fs::read_to_string(&target)?, "through");
    let refused = links(LinkAtWriteTarget::Refuse)?.open_write(&link, WriteOptions::default());
    let error = refused.err().ok_or("opened")?;
    assert_eq!(
        crate::violation(&error).ok_or("no violation")?.message(),
        format!(
            "Refusing to write to {}: it is a symbolic link.",
            link.display()
        )
    );
    write(
        &links(LinkAtWriteTarget::Replace)?,
        &link,
        WriteOptions::default(),
        "replaced",
    )?;
    assert!(!std::fs::symlink_metadata(&link)?.is_symlink());
    assert_eq!(std::fs::read_to_string(&link)?, "replaced");
    assert_eq!(std::fs::read_to_string(&target)?, "through");
    Ok(())
}

#[test]
fn containment_refuses_a_write_through_a_dangling_link_that_escapes() -> TestResult {
    let scratch = Scratch::new()?;
    let root = scratch.dir("root")?;
    let outside = scratch.dir("outside")?;
    let dangling = scratch.link("root/x", &outside.join("new"))?;
    let fs = LocalFs::default().with_policy(Overrides {
        root: Some(Some(root.clone())),
        ..Overrides::default()
    })?;
    let error = fs
        .open_write(&dangling, WriteOptions::default())
        .err()
        .ok_or("opened")?;
    let violation = crate::violation(&error).ok_or("no policy violation")?;
    assert_eq!(violation.kind(), crate::ViolationKind::OutsideRoot);
    assert!(!outside.join("new").exists());
    let inside = scratch.link("root/y", &root.join("later"))?;
    write(&fs, &inside, WriteOptions::default(), "kept")?;
    assert_eq!(std::fs::read_to_string(root.join("later"))?, "kept");
    Ok(())
}

#[test]
fn an_atomic_write_replaces_the_target_only_on_commit() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.file("config", "old")?;
    let fs = LocalFs::default();
    let atomic = WriteOptions {
        atomic: Some(true),
        ..WriteOptions::default()
    };
    let mut writer = fs.open_write(&path, atomic)?;
    assert!(writer.is_atomic());
    writer.write_all(b"new")?;
    assert_eq!(std::fs::read_to_string(&path)?, "old");
    drop(writer);
    assert_eq!(std::fs::read_to_string(&path)?, "old");
    assert_eq!(
        std::fs::read_dir(scratch.root())?.count(),
        1,
        "the temp file is gone"
    );
    write(&fs, &path, atomic, "new")?;
    assert_eq!(std::fs::read_to_string(&path)?, "new");
    assert_eq!(std::fs::read_dir(scratch.root())?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_atomic_write_keeps_the_mode_and_replaces_a_link_unless_asked_to_write_through() -> TestResult
{
    let scratch = Scratch::new()?;
    let path = scratch.file("kept", "old")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
    let atomic = WriteOptions {
        atomic: Some(true),
        ..WriteOptions::default()
    };
    let fs = LocalFs::default();
    write(&fs, &path, atomic, "new")?;
    assert_eq!(mode_of(&path)?, 0o640);
    let target = scratch.file("target", "t")?;
    let link = scratch.link("link", &target)?;
    write(&fs, &link, atomic, "replaced")?;
    assert!(!std::fs::symlink_metadata(&link)?.is_symlink());
    assert_eq!(std::fs::read_to_string(&target)?, "t");
    let link = scratch.link("link2", &target)?;
    let through = WriteOptions {
        link_at_target: Some(LinkAtWriteTarget::WriteThrough),
        ..atomic
    };
    write(&fs, &link, through, "through")?;
    assert!(std::fs::symlink_metadata(&link)?.is_symlink());
    assert_eq!(std::fs::read_to_string(&target)?, "through");
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_atomic_write_through_a_chain_it_cannot_resolve_fails() -> TestResult {
    let scratch = Scratch::new()?;
    let mut target = scratch.file("target", "t")?;
    for hop in (0..45).rev() {
        target = scratch.link(&format!("link{hop}"), &target)?;
    }
    let through = WriteOptions {
        atomic: Some(true),
        link_at_target: Some(LinkAtWriteTarget::WriteThrough),
        ..WriteOptions::default()
    };
    let error = write(&LocalFs::default(), &target, through, "new")
        .err()
        .ok_or("wrote")?;
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    // No link along the chain was replaced.
    for hop in 0..45 {
        let link = scratch.path(&format!("link{hop}"));
        assert!(std::fs::symlink_metadata(&link)?.is_symlink(), "link{hop}");
    }
    assert_eq!(std::fs::read_to_string(scratch.path("target"))?, "t");
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_atomic_write_of_a_new_file_gets_the_mode_a_created_file_gets() -> TestResult {
    let scratch = Scratch::new()?;
    let created = scratch.path("created");
    File::create(&created)?;
    let atomic = WriteOptions {
        atomic: Some(true),
        ..WriteOptions::default()
    };
    let fs = LocalFs::default();
    let new = scratch.path("new");
    write(&fs, &new, atomic, "x")?;
    assert_eq!(mode_of(&new)?, mode_of(&created)?);
    let explicit = scratch.path("explicit");
    write(
        &fs,
        &explicit,
        WriteOptions {
            mode: Some(0o604),
            ..atomic
        },
        "x",
    )?;
    assert_eq!(mode_of(&explicit)?, 0o604);
    Ok(())
}

#[test]
fn an_atomic_write_of_a_longest_name_keeps_its_temp_name_short_enough() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.path(&"n".repeat(MAX_NAME_BYTES));
    let atomic = WriteOptions {
        atomic: Some(true),
        ..WriteOptions::default()
    };
    write(&LocalFs::default(), &path, atomic, "long")?;
    assert_eq!(std::fs::read_to_string(&path)?, "long");
    assert_eq!(std::fs::read_dir(scratch.root())?.count(), 1);
    Ok(())
}

#[test]
fn a_temp_name_cuts_the_target_name_at_a_character_boundary() {
    let suffix = "0123456789abcdef";
    assert_eq!(temp_name("config", suffix), ".config.0123456789abcdef.tmp");
    let long = "\u{e9}".repeat(200);
    let name = temp_name(&long, suffix);
    assert!(name.len() <= MAX_NAME_BYTES, "{}", name.len());
    assert!(name.ends_with(".0123456789abcdef.tmp"));
    assert!(name.len() > MAX_NAME_BYTES - 2);
}

#[test]
fn the_policy_can_make_writes_atomic_but_never_appends() -> TestResult {
    let scratch = Scratch::new()?;
    let fs = LocalFs::default().with_policy(Overrides {
        atomic_writes: Some(Some(true)),
        ..Overrides::default()
    })?;
    let path = scratch.file("f", "x")?;
    assert!(fs.open_write(&path, WriteOptions::default())?.is_atomic());
    assert!(
        !fs.open_write(
            &path,
            WriteOptions {
                append: true,
                ..WriteOptions::default()
            }
        )?
        .is_atomic()
    );
    assert!(
        !fs.open_write(
            &path,
            WriteOptions {
                atomic: Some(false),
                ..WriteOptions::default()
            }
        )?
        .is_atomic()
    );
    Ok(())
}

#[test]
fn a_read_write_handle_reads_back() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.path("temp");
    let mut file = LocalFs::default().open_write_handle(
        &path,
        WriteOptions {
            read: true,
            ..WriteOptions::default()
        },
    )?;
    file.write_all(b"abc")?;
    use std::io::Seek;
    file.seek(io::SeekFrom::Start(0))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    assert_eq!(text, "abc");
    Ok(())
}

#[cfg(unix)]
#[test]
fn rename_replaces_a_link_at_the_destination_by_default() -> TestResult {
    let scratch = Scratch::new()?;
    let target = scratch.file("target", "t")?;
    let link = scratch.link("dst", &target)?;
    let src = scratch.file("src", "s")?;
    let fs = LocalFs::default();
    fs.rename(&src, &link, None)?;
    assert!(!std::fs::symlink_metadata(&link)?.is_symlink());
    assert_eq!(std::fs::read_to_string(&target)?, "t");
    let link = scratch.link("dst2", &target)?;
    let src = scratch.file("src2", "s2")?;
    fs.rename(&src, &link, Some(LinkAtWriteTarget::WriteThrough))?;
    assert!(std::fs::symlink_metadata(&link)?.is_symlink());
    assert_eq!(std::fs::read_to_string(&target)?, "s2");
    let src = scratch.file("src3", "s3")?;
    assert!(
        links(LinkAtWriteTarget::Refuse)?
            .rename(&src, &link, None)
            .is_err()
    );
    Ok(())
}

#[test]
fn remove_create_dir_and_set_times_return_the_os_errors() -> TestResult {
    let scratch = Scratch::new()?;
    let fs = LocalFs::default();
    let missing = scratch.path("missing");
    let ours = fs.remove(&missing).err().ok_or("removed")?;
    let theirs = std::fs::remove_file(&missing).err().ok_or("removed")?;
    assert_eq!(ours.raw_os_error(), theirs.raw_os_error());
    let folder = scratch.path("d");
    fs.create_dir(&folder)?;
    assert_eq!(
        fs.create_dir(&folder).err().ok_or("created")?.kind(),
        io::ErrorKind::AlreadyExists
    );
    let file = scratch.file("timed", "t")?;
    fs.set_times(&file, 1_000_000_000)?;
    let modified = std::fs::metadata(&file)?.modified()?;
    assert_eq!(
        modified,
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)
    );
    assert!(fs.set_times(&missing, 0).is_err());
    Ok(())
}

/// The accesses an in-place write opens with: write-only, appending, and
/// reading as well.
#[cfg(windows)]
fn in_place_accesses() -> [WriteOptions; 3] {
    [
        WriteOptions::default(),
        WriteOptions {
            append: true,
            truncate: false,
            ..WriteOptions::default()
        },
        WriteOptions {
            read: true,
            ..WriteOptions::default()
        },
    ]
}

/// A junction at `link` to the folder `target`, which needs no privilege.
#[cfg(windows)]
fn junction(link: &Path, target: &Path) -> TestResult {
    let made = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .output()?;
    if made.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&made.stderr).into_owned().into())
    }
}

#[cfg(windows)]
#[test]
fn a_no_follow_open_reads_the_tag_on_every_access() -> TestResult {
    let scratch = Scratch::new()?;
    let plain = scratch.file("plain.txt", "old")?;
    for options in &in_place_accesses() {
        let mut file = open_in_place(&plain, options, true)?;
        file.write_all(b"new")?;
    }
    // Truncated, appended to, then truncated again.
    assert_eq!(std::fs::read_to_string(&plain)?, "new");
    Ok(())
}

#[cfg(windows)]
#[test]
fn a_no_follow_open_refuses_a_link_on_its_handle() -> TestResult {
    let scratch = Scratch::new()?;
    let target = scratch.file("target.txt", "kept")?;
    let folder = scratch.dir("folder")?;
    // A symbolic link needs privilege or Developer Mode; without either
    // only the junction is checked.
    let link = scratch.path("link.txt");
    let checked = std::os::windows::fs::symlink_file(&target, &link)
        .is_ok()
        .then_some(link);
    if let Some(link) = &checked {
        for options in &in_place_accesses() {
            let error = open_in_place(link, options, true)
                .err()
                .ok_or("wrote through")?;
            let refusal = crate::violation(&error).ok_or_else(|| error.to_string())?;
            assert!(refusal.message().contains("symbolic link"), "{error}");
        }
    }
    assert_eq!(std::fs::read_to_string(&target)?, "kept");
    // A junction is a folder: the open fails, refused or not, and nothing
    // is written into the folder it names.
    let junction_path = scratch.path("junction");
    junction(&junction_path, &folder)?;
    for options in &in_place_accesses() {
        assert!(open_in_place(&junction_path, options, true).is_err());
    }
    assert_eq!(std::fs::read_dir(&folder)?.count(), 0);
    Ok(())
}
