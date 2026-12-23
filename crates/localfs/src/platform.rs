//! The operating-system calls the layer makes beyond `std::fs`.
use crate::fs::LinkTest;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Whether `path` is a link as `test` counts them; a path that cannot be
/// examined is none.
pub(crate) fn is_link(path: &Path, test: LinkTest) -> bool {
    #[cfg(windows)]
    {
        windows::is_link(path, test)
    }
    #[cfg(not(windows))]
    {
        let _ = test;
        std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink())
    }
}

/// Adds the flags an open asks for beyond `std::fs::OpenOptions`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExtraFlags {
    pub no_follow: bool,
    pub non_blocking: bool,
    pub no_ctty: bool,
}
impl ExtraFlags {
    pub(crate) fn apply(self, options: &mut OpenOptions) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut flags = 0;
            if self.no_follow {
                flags |= libc::O_NOFOLLOW;
            }
            if self.non_blocking {
                flags |= libc::O_NONBLOCK;
            }
            if self.no_ctty {
                flags |= libc::O_NOCTTY;
            }
            if flags != 0 {
                options.custom_flags(flags);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // The non-blocking and controlling-terminal flags have no
            // Windows meaning. Not following a link opens the reparse point
            // itself; the caller checks the handle with `opened`.
            let _ = (self.non_blocking, self.no_ctty);
            if self.no_follow {
                options.custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT);
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (self, options);
        }
    }
}

/// What an open made with [`ExtraFlags::no_follow`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opened {
    /// The file the path names: no link was there.
    File,
    /// A symbolic link, a junction or another reparse point that names a
    /// file elsewhere, opened itself rather than followed. Only Windows
    /// gets this far: `O_NOFOLLOW` fails the open instead.
    #[cfg_attr(not(windows), expect(dead_code, reason = "only Windows opens a link"))]
    Link,
    /// Another kind of reparse point (deduplicated, cloud or app-execution
    /// files), opened itself. Its filter driver was bypassed, so the handle
    /// must not be used for data; the caller opens the path again normally.
    #[cfg_attr(not(windows), expect(dead_code, reason = "a Windows file kind"))]
    OtherReparsePoint,
}

/// Asks, for a write opened with [`ExtraFlags::no_follow`], for the access
/// [`opened`] needs to read the handle's reparse tag, which a write-only
/// handle lacks on Windows. `read` and `append` are the open's.
pub(crate) fn ask_write_access_for_link_check(options: &mut OpenOptions, read: bool, append: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.access_mode(windows::no_follow_write_access(read, append));
    }
    #[cfg(not(windows))]
    {
        let _ = (options, read, append);
    }
}

/// What `file`, opened with [`ExtraFlags::no_follow`], holds.
///
/// # Errors
/// The handle query's (Windows).
pub(crate) fn opened(file: &File) -> io::Result<Opened> {
    #[cfg(windows)]
    {
        Ok(match windows::handle_reparse_tag(file)? {
            None => Opened::File,
            Some(tag) if windows::is_name_surrogate(tag) => Opened::Link,
            Some(_) => Opened::OtherReparsePoint,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Ok(Opened::File)
    }
}

/// The OS's error for a path whose links cannot all be followed: `ELOOP`,
/// or Windows' `ERROR_CANT_RESOLVE_FILENAME`.
pub(crate) fn too_many_links() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ELOOP)
    }
    #[cfg(windows)]
    {
        const ERROR_CANT_RESOLVE_FILENAME: i32 = 1921;
        io::Error::from_raw_os_error(ERROR_CANT_RESOLVE_FILENAME)
    }
    #[cfg(not(any(unix, windows)))]
    {
        io::Error::other("too many levels of symbolic links")
    }
}

/// Whether `error` is the open's refusal of a link under `O_NOFOLLOW`.
pub(crate) fn is_no_follow_refusal(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// Puts a descriptor opened non-blocking back into blocking mode.
pub(crate) fn set_blocking(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a descriptor `file` keeps open for the call.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above; only the status flags change.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(())
    }
}

/// Whether `metadata` describes a FIFO, socket or device.
pub(crate) fn is_special(metadata: &std::fs::Metadata) -> bool {
    !metadata.is_file() && !metadata.is_dir() && !metadata.is_symlink()
}

/// Sets the access and modification times of `path` to `seconds` past the
/// epoch, by path, following links (`os.utime(path, (t, t))`). Retries an
/// interrupted call.
#[cfg(unix)]
pub(crate) fn set_times(path: &Path, seconds: i64) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let time = libc::timespec {
        tv_sec: seconds as _,
        tv_nsec: 0,
    };
    let times = [time, time];
    for _ in 0..u16::MAX {
        // SAFETY: the path is NUL-terminated and both timespecs outlive the call.
        if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error);
        }
    }
    Err(io::ErrorKind::Interrupted.into())
}

/// Sets both times through a handle opened for writing, which grants the
/// right to set them.
#[cfg(not(unix))]
pub(crate) fn set_times(path: &Path, seconds: i64) -> io::Result<()> {
    let timestamp = crate::write::timestamp(seconds);
    OpenOptions::new().write(true).open(path).and_then(|file| {
        file.set_times(
            std::fs::FileTimes::new()
                .set_accessed(timestamp)
                .set_modified(timestamp),
        )
    })
}

/// Takes the exclusive advisory lock on `file` without waiting.
pub(crate) fn try_lock(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(windows)]
mod windows;
