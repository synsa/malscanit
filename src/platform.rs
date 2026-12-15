//! The few operations that differ between Unix and Windows.

use std::borrow::Cow;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Opens a file for reading. The site's owner may change files during the scan:
/// on Unix this does not hang if one becomes a FIFO, or follow it if it becomes
/// a symlink.
pub fn open(path: &Path, follow_symlinks: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = if follow_symlinks { 0 } else { libc::O_NOFOLLOW };
        options.custom_flags(libc::O_NONBLOCK | nofollow);
    }
    #[cfg(not(unix))]
    let _ = follow_symlinks;
    options.open(path)
}

/// When the file last changed, in seconds since the epoch. Unix has a change
/// time that cannot be set to a false value; elsewhere this is the modified time.
pub fn changed(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::ctime(meta);
    #[cfg(not(unix))]
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

/// The full path of something that exists.
pub fn full_path(path: &Path) -> io::Result<PathBuf> {
    if cfg!(windows) {
        // canonicalize() would give \\?\C:\..., which other programs reject.
        path.metadata()?;
        std::path::absolute(path)
    } else {
        path.canonicalize()
    }
}

/// Path text for matching, with `/` as the separator on every system.
pub fn with_slashes(path: &[u8]) -> Cow<'_, [u8]> {
    if cfg!(windows) && path.contains(&b'\\') {
        path.iter().map(|&b| if b == b'\\' { b'/' } else { b }).collect::<Vec<_>>().into()
    } else {
        path.into()
    }
}

pub fn cache_dir() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let base = if cfg!(windows) {
        var("LOCALAPPDATA")
    } else {
        var("XDG_CACHE_HOME").or_else(|| var("HOME").map(|h| h.join(".cache")))
    };
    Some(base?.join("malscanit"))
}

/// Whether a terminal here can be expected to understand color codes. The old
/// Windows console prints them as text.
pub fn has_color() -> bool {
    let set = |name| std::env::var_os(name).is_some();
    !set("NO_COLOR") && (!cfg!(windows) || set("WT_SESSION") || set("TERM"))
}
