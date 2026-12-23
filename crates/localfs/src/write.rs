//! Writing, renaming, creating and deleting.
use crate::error::PolicyViolation;
use crate::fs::LocalFs;
use crate::path::resolve;
use crate::platform::{self, ExtraFlags, Opened};
use crate::policy::LinkAtWriteTarget;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::time::Duration;
use std::time::SystemTime;

/// How [`LocalFs::open_write`] opens a file. The default is
/// `File::create`: write, create, truncate, mode 0666 before the umask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOptions {
    /// Also open for reading.
    pub read: bool,
    /// The creation mode; `None` is 0666, or 0600 with `secret`.
    pub mode: Option<u32>,
    /// Create the file 0600, and missing parents 0700, at creation time.
    pub secret: bool,
    /// Append (`O_APPEND`) instead of truncating.
    pub append: bool,
    /// Fail if anything, including a dangling link, is at the path
    /// (`O_CREAT|O_EXCL`).
    pub exclusive: bool,
    /// Truncate an existing file (`O_TRUNC`).
    pub truncate: bool,
    /// Create missing parent folders first.
    pub create_parents: bool,
    /// The mode for missing parents; `None` is 0777, or 0700 with `secret`.
    pub parent_mode: Option<u32>,
    /// Write a temp file beside the target and rename it over the target on
    /// [`Writer::commit`]. `None` defers to the policy's `atomic_writes`.
    /// Appending, exclusive and non-truncating writes are never atomic.
    pub atomic: Option<bool>,
    /// An atomic write keeps an existing target's mode.
    pub preserve_mode: bool,
    /// What a link at the path does; the policy can only tighten it. `None`
    /// is the policy's choice for in-place writes and `Replace` for atomic
    /// ones (rename semantics). Exclusive writes never follow a link.
    pub link_at_target: Option<LinkAtWriteTarget>,
}
impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            read: false,
            mode: None,
            secret: false,
            append: false,
            exclusive: false,
            truncate: true,
            create_parents: false,
            parent_mode: None,
            atomic: None,
            preserve_mode: true,
            link_at_target: None,
        }
    }
}
impl WriteOptions {
    fn create_mode(&self) -> Option<u32> {
        self.mode.or(self.secret.then_some(0o600))
    }
}

/// An open write. In-place writes are done once written; an atomic write
/// replaces its target only on [`Writer::commit`], and dropping it
/// uncommitted removes the temp file and leaves the target untouched.
#[derive(Debug)]
pub struct Writer {
    file: File,
    atomic: Option<Pending>,
}
/// An atomic write's temp file, removed when dropped unless committed.
#[derive(Debug)]
struct Pending {
    temp: PathBuf,
    target: PathBuf,
    committed: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}
impl Writer {
    pub fn file(&self) -> &File {
        &self.file
    }
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
    pub fn is_atomic(&self) -> bool {
        self.atomic.is_some()
    }
    /// Commits the write: an atomic one is flushed, synced and renamed over
    /// its target, and on Unix the folder is synced so the rename survives
    /// a crash; on failure the temp file is removed.
    ///
    /// On Windows a rename that another process's open handle blocks
    /// (antivirus, an indexer, an editor) is retried for up to a second.
    ///
    /// # Errors
    /// The flush, sync or rename's. The folder sync is best effort: the
    /// target is already replaced when it runs, and some file systems do
    /// not sync folders.
    pub fn commit(mut self) -> io::Result<()> {
        let Some(mut pending) = self.atomic.take() else {
            return self.file.flush();
        };
        self.file.flush()?;
        self.file.sync_all()?;
        rename_with_retry(&pending.temp, &pending.target)?;
        pending.committed = true;
        sync_parent(&pending.target);
        Ok(())
    }
    /// The handle of an in-place write.
    pub(crate) fn into_file(self) -> File {
        self.file
    }
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl LocalFs {
    /// Opens `path` for writing.
    ///
    /// With the default policy and options this is `File::create(path)`.
    /// The options map onto the `open(2)` combinations call sites use.
    ///
    /// # Errors
    /// The operating system's, or a refusal: read-only policy, a file the CLI
    /// ships, a path outside the roots, or a link the link mode refuses.
    pub fn open_write(&self, path: &Path, options: WriteOptions) -> io::Result<Writer> {
        self.check_change(path, "write to")?;
        let atomic = options
            .atomic
            .or(self.policy().atomic_writes())
            .unwrap_or(false)
            && !options.append
            && !options.exclusive
            && options.truncate;
        let requested = options
            .link_at_target
            .or(atomic.then_some(LinkAtWriteTarget::Replace));
        let link_mode = self.link_mode(requested);
        if atomic {
            let target = self.atomic_target(path, link_mode)?;
            self.create_parents_of(&target, &options)?;
            return self.open_atomic(target, &options);
        }
        if options.exclusive {
            self.refuse_link(path, link_mode)?;
        } else {
            self.prepare_target(path, link_mode)?;
        }
        self.create_parents_of(path, &options)?;
        let no_follow = link_mode != LinkAtWriteTarget::WriteThrough && !options.exclusive;
        let file = open_in_place(path, &options, no_follow)?;
        Ok(Writer { file, atomic: None })
    }
    /// A plain handle for an in-place write, for callers that own the write
    /// themselves (positional writes, writer threads).
    ///
    /// # Errors
    /// As [`LocalFs::open_write`].
    pub fn open_write_handle(&self, path: &Path, options: WriteOptions) -> io::Result<File> {
        let writer = self.open_write(
            path,
            WriteOptions {
                atomic: Some(false),
                ..options
            },
        )?;
        Ok(writer.into_file())
    }
    /// The site's link choice, tightened by the policy.
    pub(crate) fn link_mode(&self, requested: Option<LinkAtWriteTarget>) -> LinkAtWriteTarget {
        let policy = self.policy().link_at_write_target();
        requested.map_or(policy, |requested| requested.max(policy))
    }
    fn refuse_link(&self, path: &Path, mode: LinkAtWriteTarget) -> Result<(), PolicyViolation> {
        if mode == LinkAtWriteTarget::Refuse && self.is_link(path, crate::LinkTest::Symlink) {
            return Err(link_refusal(path));
        }
        Ok(())
    }
    fn prepare_target(&self, path: &Path, mode: LinkAtWriteTarget) -> io::Result<()> {
        self.refuse_link(path, mode)?;
        if mode == LinkAtWriteTarget::Replace && self.is_link(path, crate::LinkTest::Symlink) {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
    /// The path the temp file is renamed over: the link itself for
    /// `Replace`, its target for `WriteThrough`.
    ///
    /// # Errors
    /// The OS's error for too many links (`ELOOP`) for a link whose chain
    /// cannot be resolved, as an open through it fails, rather than
    /// replacing the link the resolution stopped at.
    fn atomic_target(&self, path: &Path, mode: LinkAtWriteTarget) -> io::Result<PathBuf> {
        self.refuse_link(path, mode)?;
        if mode == LinkAtWriteTarget::WriteThrough && self.is_link(path, crate::LinkTest::Symlink) {
            return resolve(path).ok_or_else(platform::too_many_links);
        }
        Ok(path.to_path_buf())
    }
    fn create_parents_of(&self, path: &Path, options: &WriteOptions) -> io::Result<()> {
        if !options.create_parents {
            return Ok(());
        }
        match path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => {
                let mode =
                    options
                        .parent_mode
                        .unwrap_or(if options.secret { 0o700 } else { 0o777 });
                self.create_dir_all(parent, mode)
            }
            None => Ok(()),
        }
    }
    fn open_atomic(&self, target: PathBuf, options: &WriteOptions) -> io::Result<Writer> {
        let mode = fixed_mode(&target, options);
        let (file, temp) = create_temp_beside(&target, mode.is_some())?;
        let pending = Pending {
            temp,
            target,
            committed: false,
        };
        if let Some(mode) = mode {
            set_handle_mode(&file, mode)?;
        }
        Ok(Writer {
            file,
            atomic: Some(pending),
        })
    }

    /// Renames `src` over `dst` (`os.replace` semantics: a link at `dst` is
    /// replaced itself), unless the site asks `WriteThrough` (rename over the
    /// link's target) or the policy refuses links at write targets.
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn rename(
        &self,
        src: &Path,
        dst: &Path,
        link_at_target: Option<LinkAtWriteTarget>,
    ) -> io::Result<()> {
        self.check_change(dst, "write to")?;
        let mode = self.link_mode(Some(link_at_target.unwrap_or(LinkAtWriteTarget::Replace)));
        let target = self.atomic_target(dst, mode)?;
        std::fs::rename(src, target)
    }
    /// Deletes one file (`std::fs::remove_file`). A link is removed itself.
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn remove(&self, path: &Path) -> io::Result<()> {
        self.check_change(path, "delete")?;
        std::fs::remove_file(path)
    }
    /// Creates one folder (`std::fs::create_dir`).
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn create_dir(&self, path: &Path) -> io::Result<()> {
        self.check_change(path, "create")?;
        std::fs::create_dir(path)
    }
    /// Creates a folder and its missing parents with `mode` (before the
    /// umask; ignored where modes do not exist).
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn create_dir_all(&self, path: &Path, mode: u32) -> io::Result<()> {
        self.check_change(path, "create")?;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        builder.create(path)
    }
    /// Sets the access and modification times to `seconds` past the epoch,
    /// following links, as `os.utime(path, (t, t))` does.
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn set_times(&self, path: &Path, seconds: i64) -> io::Result<()> {
        self.check_change(path, "change")?;
        platform::set_times(path, seconds)
    }
    /// Sets `path`'s permission bits.
    ///
    /// # Errors
    /// The operating system's, or a refusal.
    pub fn set_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
        self.check_change(path, "change")?;
        set_mode(path, mode)
    }
}

fn link_refusal(path: &Path) -> PolicyViolation {
    PolicyViolation::refused(format!(
        "Refusing to write to {}: it is a symbolic link.",
        path.display()
    ))
}

/// Opens `path` for an in-place write; with `no_follow`, a link at `path`
/// is never written through.
///
/// On Unix `O_NOFOLLOW` fails the open on a link. Windows has no such flag:
/// the open takes the reparse point itself (`FILE_FLAG_OPEN_REPARSE_POINT`)
/// and the handle is checked, so a link that appears after the caller's
/// check is refused rather than followed. The truncation waits for that
/// check, so a refused open changes nothing. Another kind of reparse point
/// (a deduplicated or cloud file) is opened again normally, since writing
/// through its reparse-point handle would bypass its filter driver; a link
/// swapped in during that second open is the one window left.
fn open_in_place(path: &Path, options: &WriteOptions, no_follow: bool) -> io::Result<File> {
    if !no_follow || cfg!(not(windows)) {
        return in_place_options(options, no_follow).open(path);
    }
    let deferred = WriteOptions {
        truncate: false,
        ..*options
    };
    let file = in_place_options(&deferred, true).open(path)?;
    match platform::opened(&file)? {
        Opened::Link => Err(link_refusal(path).into()),
        Opened::OtherReparsePoint => {
            drop(file);
            in_place_options(options, false).open(path)
        }
        Opened::File => {
            if options.truncate && !options.append {
                file.set_len(0)?;
            }
            Ok(file)
        }
    }
}

fn in_place_options(options: &WriteOptions, no_follow: bool) -> OpenOptions {
    let mut open = OpenOptions::new();
    open.read(options.read).write(true);
    if options.append {
        open.append(true).create(true);
    } else if options.exclusive {
        open.create_new(true);
    } else {
        open.create(true).truncate(options.truncate);
    }
    #[cfg(unix)]
    if let Some(mode) = options.create_mode() {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(mode);
    }
    if no_follow {
        platform::ask_write_access_for_link_check(&mut open, options.read, options.append);
    }
    ExtraFlags {
        no_follow,
        ..ExtraFlags::default()
    }
    .apply(&mut open);
    open
}

/// The longest file name the temp file may have, in bytes: `NAME_MAX` on
/// Unix file systems, and within Windows' 255 UTF-16 units.
const MAX_NAME_BYTES: usize = 255;

/// The time [`rename_with_retry`] keeps retrying, and the pause between
/// attempts, as the agent toolkit's Python writer does.
#[cfg(windows)]
const RENAME_RETRY_FOR: Duration = Duration::from_secs(1);
#[cfg(windows)]
const RENAME_RETRY_PAUSE: Duration = Duration::from_millis(50);

/// `std::fs::rename`, retried briefly on Windows while another handle
/// blocks it: access denied, a sharing violation or a lock violation.
fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        let deadline = std::time::Instant::now() + RENAME_RETRY_FOR;
        loop {
            match std::fs::rename(from, to) {
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                    ) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(RENAME_RETRY_PAUSE);
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    std::fs::rename(from, to)
}

/// Syncs the folder holding `path`, so a rename into it is durable. Best
/// effort: errors are ignored.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    {
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if let Ok(folder) = File::open(directory) {
            let _ = folder.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The temp file's name for a target named `name` and a random `suffix`:
/// `.<name>.<suffix>.tmp`, with `name` cut at a character boundary so the
/// whole stays within [`MAX_NAME_BYTES`]. The random suffix keeps a cut
/// name unique.
fn temp_name(name: &str, suffix: &str) -> String {
    let room = MAX_NAME_BYTES.saturating_sub(".".len() + ".".len() + suffix.len() + ".tmp".len());
    let mut end = name.len().min(room);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!(".{}.{suffix}.tmp", &name[..end])
}

/// Creates a new temp file beside `target`, named by [`temp_name`].
///
/// With `private` it is created 0600, for a caller that sets its final
/// mode on the handle; otherwise 0666 less the umask, which the kernel
/// applies, so the process umask is never read or changed.
fn create_temp_beside(target: &Path, private: bool) -> io::Result<(File, PathBuf)> {
    let directory = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let mut last = io::Error::from(io::ErrorKind::AlreadyExists);
    for attempt in 0..100u32 {
        let temp = directory.join(temp_name(&name, &unique_suffix(attempt)));
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(if private { 0o600 } else { 0o666 });
        }
        #[cfg(not(unix))]
        let _ = private;
        match open.open(&temp) {
            Ok(file) => return Ok((file, temp)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

pub(crate) fn unique_suffix(attempt: u32) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(attempt);
    hasher.write_u32(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    hasher.write_u128(nanos);
    format!("{:016x}", hasher.finish())
}

/// The mode an atomic write's file ends with, when one is fixed: the
/// explicit mode, else the existing target's (not a link's). `None` leaves
/// the mode the creation gave it, 0666 less the umask.
fn fixed_mode(target: &Path, options: &WriteOptions) -> Option<u32> {
    if let Some(mode) = options.create_mode() {
        return Some(mode);
    }
    if options.preserve_mode
        && let Ok(metadata) = std::fs::symlink_metadata(target)
        && !metadata.is_symlink()
    {
        return Some(permission_bits(&metadata));
    }
    None
}

#[cfg(unix)]
fn permission_bits(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}
#[cfg(not(unix))]
fn permission_bits(metadata: &std::fs::Metadata) -> u32 {
    if metadata.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}
/// Sets the permission bits of the file `file` holds open, so no other
/// file can take its name in between.
fn set_handle_mode(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(mode & 0o222 == 0);
        file.set_permissions(permissions)
    }
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_readonly(mode & 0o222 == 0);
        std::fs::set_permissions(path, permissions)
    }
}

/// `seconds` past the epoch, before it when negative.
#[cfg(not(unix))]
pub(crate) fn timestamp(seconds: i64) -> SystemTime {
    if seconds < 0 {
        SystemTime::UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    } else {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.unsigned_abs())
    }
}

#[cfg(test)]
mod tests;
