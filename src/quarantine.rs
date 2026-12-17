//! Moves files out of a web folder, and back. Nothing is ever lost: a file is removed
//! from one place only when a complete copy is in the other.
//!
//! The customer, or someone who broke in, may change the web folder meanwhile, and this
//! often runs as root. So no link in it is followed, each folder is held open while its
//! files are moved, and only files that are still what the list says are touched.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::report::printable;
use crate::scanner::Match;
use crate::severity::{self, Severity};
use crate::{Result, platform};

const RECORD: &str = "moved.tsv";
/// The ratings, in the order of a list.
const ORDER: [&str; 4] = ["HIGH", "SAME", "MEDIUM", "LOW"];

/// One line of a list, or of the record of what was moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `HIGH`, `MEDIUM` or `LOW`, or `SAME` for a copy of a file that the user named.
    pub rating: String,
    /// The site needs a clean copy of this file, if it uses it.
    pub replace: bool,
    pub sha256: String,
    /// In the web folder.
    pub path: PathBuf,
    pub reason: String,
}

impl Entry {
    /// Only these are moved unless the user says otherwise.
    fn is_sure(&self) -> bool {
        self.rating == "HIGH" || self.rating == "SAME"
    }

    fn line(&self) -> String {
        let note = if self.replace { "REPLACE" } else { "-" };
        format!("{}\t{note}\t{}\t{}\t{}\n", self.rating, self.sha256, escape(&self.path), self.reason)
    }

    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.splitn(5, '\t');
        let mut next = || fields.next();
        let (rating, note, sha256, path) = (next()?, next()?, next()?, unescape(next()?)?);
        let safe = !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)));
        let hash = sha256.len() == 64 && sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let known = ORDER.contains(&rating) && matches!(note, "REPLACE" | "-");
        (safe && hash && known).then(|| Self {
            rating: rating.into(),
            replace: note == "REPLACE",
            sha256: sha256.into(),
            path,
            reason: fields.next().unwrap_or_default().into(),
        })
    }
}

/// Writes any name on one line, so that [`unescape`] gives the same name back.
fn escape(path: &Path) -> String {
    let parts = path.as_os_str().as_bytes().split(|&b| b == b'\\');
    parts.map(printable).collect::<Vec<_>>().join("\\\\")
}

fn unescape(text: &str) -> Option<PathBuf> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&b, more)) = rest.split_first() {
        rest = more;
        if b != b'\\' {
            bytes.push(b);
            continue;
        }
        match rest {
            [b'\\', more @ ..] => {
                bytes.push(b'\\');
                rest = more;
            }
            [b'x', a, b, more @ ..] => {
                let digit = |b: u8| char::from(b).to_digit(16);
                bytes.push((digit(*a)? * 16 + digit(*b)?) as u8);
                rest = more;
            }
            _ => return None,
        }
    }
    (!bytes.contains(&0)).then(|| OsString::from_vec(bytes).into())
}

/// A folder that is held open, so that nobody can swap it for another.
struct Folder(OwnedFd);

impl Folder {
    fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(rustix::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?))
    }

    /// Opens the folder that holds `file`, a path below this one, without following links.
    fn parent_of<'a>(&self, file: &'a Path) -> io::Result<(Self, &'a OsStr)> {
        let mut folder = self.0.try_clone()?;
        let (parent, name) = file.parent().zip(file.file_name()).ok_or(io::ErrorKind::InvalidInput)?;
        for part in parent.components() {
            let Component::Normal(part) = part else { return Err(io::ErrorKind::InvalidInput.into()) };
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            folder = rustix::fs::openat(&folder, part, flags, Mode::empty())?;
        }
        Ok((Self(folder), name))
    }

    /// Opens an ordinary file. Fails for a link, and does not hang on a FIFO.
    fn file(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(rustix::fs::openat(&self.0, name, flags, Mode::empty())?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("it is not a file"));
        }
        Ok(file)
    }

    /// Creates a file that only we can read. Fails if anything has that name.
    fn create(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(File::from(rustix::fs::openat(&self.0, name, flags, Mode::RUSR | Mode::WUSR)?))
    }

    /// Removes `name` if it is still `file`.
    fn remove(&self, name: &OsStr, file: &File) -> io::Result<()> {
        let (there, ours) = (rustix::fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?, rustix::fs::fstat(file)?);
        if (there.st_dev, there.st_ino) != (ours.st_dev, ours.st_ino) {
            return Err(io::Error::other("another file took its place"));
        }
        Ok(rustix::fs::unlinkat(&self.0, name, AtFlags::empty())?)
    }
}

fn sha256(mut file: impl Read) -> io::Result<String> {
    copy(&mut file, &mut io::sink())
}

/// Copies everything and returns the SHA-256 of what was copied.
fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<String> {
    let (mut hash, mut buffer) = (Sha256::new(), vec![0; 64 << 10]);
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect()),
            Ok(n) => {
                hash.update(&buffer[..n]);
                to.write_all(&buffer[..n])?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Moves one file if its content is what `hash` says. It keeps its owner, permissions
/// and modified time.
fn transfer(from: (&Folder, &OsStr), to: (&Folder, &OsStr), hash: &str) -> io::Result<()> {
    let mut old = from.0.file(from.1)?;
    let meta = old.metadata()?;
    let mut new = to.0.create(to.1)?;
    let done = (|| {
        if copy(&mut old, &mut new)? != hash {
            return Err(io::Error::other("it has changed"));
        }
        let ours = new.metadata()?;
        if (ours.uid(), ours.gid()) != (meta.uid(), meta.gid()) {
            fchown(&new, Some(meta.uid()), Some(meta.gid()))?;
        }
        new.set_permissions(Permissions::from_mode(meta.mode() & 0o7777))?;
        new.set_times(FileTimes::new().set_modified(meta.modified()?))?;
        new.sync_all()?;
        from.0.remove(from.1, &old)
    })();
    if done.is_err() {
        let _ = to.0.remove(to.1, &new); // the original is still there
    }
    done
}

/// Collects what to write in a list.
pub struct List {
    web: PathBuf,
    folder: Folder,
    entries: BTreeMap<PathBuf, Entry>,
    /// Files that were found but could not be listed, and why.
    pub problems: Vec<(PathBuf, String)>,
}

impl List {
    /// `web` must be a full path.
    pub fn new(web: &Path) -> Result<Self> {
        let folder = Folder::open(web).map_err(|e| format!("{}: {e}", shown(web)))?;
        Ok(Self { web: web.into(), folder, entries: BTreeMap::new(), problems: vec![] })
    }

    /// Adds a file that a scan found. `changed` is when it last changed, as the scan saw it.
    pub fn add(&mut self, path: &Path, matches: &[Match], severity: Severity, changed: i64) {
        let reason = printable(&severity::summary(matches));
        let reason = reason.strip_prefix("# ").unwrap_or(&reason);
        let other = matches.iter().any(|m| m.pattern.starts_with(b"[official:changed"));
        self.insert(path, severity.name(), reason, other, Some(changed));
    }

    /// Adds every file that is identical to `known`.
    pub fn add_like(&mut self, known: &Path) -> Result<usize> {
        let describe = |e: io::Error| format!("{}: {e}", shown(known));
        let file = platform::open(known, true).map_err(describe)?;
        let meta = file.metadata().map_err(describe)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(format!("{}: must be a file that is not empty", shown(known)).into());
        }
        let hash = sha256(file).map_err(describe)?;
        let reason = format!("Identical to {}", shown(known));
        let mut found = 0;
        let mut stack = vec![self.web.clone()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    self.problems.push((dir, e.to_string()));
                    continue;
                }
            };
            for entry in entries.flatten() {
                let Ok(meta_here) = entry.metadata() else { continue }; // does not follow links
                let path = entry.path();
                if meta_here.is_dir() {
                    stack.push(path);
                } else if meta_here.is_file()
                    && meta_here.len() == meta.len()
                    && platform::open(&path, false).and_then(sha256).is_ok_and(|h| h == hash)
                {
                    found += 1;
                    if !self.relative(&path).is_some_and(|p| self.entries.get(p).is_some_and(Entry::is_sure)) {
                        self.insert(&path, "SAME", &reason, false, None);
                    }
                }
            }
        }
        Ok(found)
    }

    fn relative<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        path.strip_prefix(&self.web).ok().filter(|p| !p.as_os_str().is_empty())
    }

    fn insert(&mut self, path: &Path, rating: &str, reason: &str, changed_by_someone: bool, changed: Option<i64>) {
        let result = (|| {
            let relative = self.relative(path).ok_or(io::Error::other("it is outside the web folder"))?;
            let (folder, name) = self.folder.parent_of(relative)?;
            let file = folder.file(name)?;
            if changed.is_some_and(|c| file.metadata().map_or(true, |m| platform::changed(&m) != c)) {
                return Err(io::Error::other("it changed during the scan"));
            }
            let replace = changed_by_someone || is_needed(name, || folder.file("wp-load.php".as_ref()).is_ok());
            Ok(Entry {
                rating: rating.into(),
                replace,
                sha256: sha256(file)?,
                path: relative.into(),
                reason: reason.into(),
            })
        })();
        match result {
            Ok(entry) => drop(self.entries.insert(entry.path.clone(), entry)),
            Err(e) => self.problems.push((path.into(), e.to_string())),
        }
    }

    /// How many entries have this rating.
    pub fn count(&self, rating: &str) -> usize {
        self.entries.values().filter(|e| e.rating == rating).count()
    }

    pub fn replace(&self) -> usize {
        self.entries.values().filter(|e| e.replace).count()
    }

    /// Writes the list to a new file, with the files that will move first.
    pub fn save(&self, path: &Path) -> Result<()> {
        let describe = |e: io::Error| format!("{}: {e}", shown(path));
        // Whoever can write to the web folder must not be able to change the list.
        if new_path(path)?.starts_with(&self.web) {
            return Err("the list must be outside the web folder".into());
        }
        let mut text = format!(
            "# Files found in {}\n# A line that starts with # is left alone.\n# rating\tthe site needs\tsha256\tfile\treason\n",
            shown(&self.web)
        );
        let mut entries: Vec<_> = self.entries.values().collect();
        entries.sort_by_key(|e| ORDER.iter().position(|r| *r == e.rating)); // equal ones stay in order
        for entry in entries {
            text += if entry.is_sure() { "" } else { "#" };
            text += &entry.line();
        }
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(describe)?;
        Ok(file.write_all(text.as_bytes()).map_err(describe)?)
    }
}

/// Whether a site may stop working without a file of this name.
fn is_needed(name: &OsStr, beside_wordpress: impl Fn() -> bool) -> bool {
    let name = name.as_bytes();
    name == b".htaccess"
        || name == b"wp-config.php"
        || name.starts_with(b"index.")
        || (name.starts_with(b"wp-") && name.ends_with(b".php") && beside_wordpress())
}

fn shown(path: &Path) -> String {
    printable(path.as_os_str().as_bytes())
}

/// The full path of something that does not exist yet.
fn new_path(path: &Path) -> Result<PathBuf> {
    let describe = |e: io::Error| format!("{}: {e}", shown(path));
    let path = std::path::absolute(path).map_err(describe)?;
    let (parent, name) = path.parent().zip(path.file_name()).ok_or_else(|| format!("{}: not a name", shown(&path)))?;
    Ok(parent.canonicalize().map_err(|e| format!("{}: {e}", shown(parent)))?.join(name))
}

/// What happened to each file.
#[derive(Debug, Default)]
pub struct Report {
    pub moved: Vec<Entry>,
    /// What was left alone, and why.
    pub skipped: Vec<(String, String)>,
}

fn read_lines(path: &Path) -> Result<Vec<String>> {
    let describe = |e: io::Error| format!("{}: {e}", shown(path));
    let file = BufReader::new(File::open(path).map_err(describe)?);
    let lines = file.lines().collect::<io::Result<Vec<_>>>().map_err(describe)?;
    // People edit these by hand, so a space in front of a line changes nothing.
    let lines = lines.iter().map(|l| l.trim_start());
    Ok(lines.filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect())
}

/// Moves the files in `list` from `web` to `quarantine`, a folder that it creates.
pub fn store(web: &Path, list: &Path, quarantine: &Path) -> Result<Report> {
    let source = Folder::open(web).map_err(|e| format!("{}: {e}", shown(web)))?;
    let lines = read_lines(list)?;
    let quarantine = new_path(quarantine)?;
    if quarantine.starts_with(web) {
        return Err("the quarantine must be outside the web folder".into());
    }
    let describe = |e: io::Error| format!("{}: {e}", shown(&quarantine));
    // Only we can look inside, whoever owns the files.
    let private = |recursive| {
        let mut builder = DirBuilder::new();
        builder.mode(0o700).recursive(recursive);
        builder
    };
    private(false).create(&quarantine).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => format!("{} exists already: use a new folder", shown(&quarantine)),
        _ => describe(e),
    })?;
    let files = quarantine.join("files");
    private(false).create(&files).map_err(describe)?;
    let record = OpenOptions::new().append(true).create_new(true).mode(0o600).open(quarantine.join(RECORD));
    let mut record = record.map_err(describe)?;

    let mut report = Report::default();
    for line in lines {
        let Some(entry) = Entry::parse(&line) else {
            report.skipped.push((printable(line.as_bytes()), "this line of the list is damaged".into()));
            continue;
        };
        let result = (|| {
            let (folder, name) = source.parent_of(&entry.path)?;
            let parent = files.join(entry.path.parent().unwrap_or(Path::new("")));
            private(true).create(&parent)?;
            transfer((&folder, name), (&Folder::open(&parent)?, name), &entry.sha256)
        })();
        match result {
            Ok(()) => {
                let written = record.write_all(entry.line().as_bytes());
                report.moved.push(entry);
                written.map_err(describe)?;
            }
            Err(e) => report.skipped.push((shown(&entry.path), why(&e))),
        }
    }
    Ok(report)
}

/// Puts files back in `web`: all of them, or only the one at the path `only`.
pub fn restore(web: &Path, quarantine: &Path, only: Option<&Path>) -> Result<Report> {
    let target = Folder::open(web).map_err(|e| format!("{}: {e}", shown(web)))?;
    let only = only.map(|p| p.strip_prefix(web).unwrap_or(p));
    let files = quarantine.join("files");
    let source = Folder::open(&files).map_err(|e| format!("{}: {e}", shown(&files)))?;
    let entries = read_lines(&quarantine.join(RECORD))?;
    let entries: Option<Vec<_>> = entries.iter().map(|l| Entry::parse(l)).collect();
    let entries = entries.ok_or_else(|| format!("{}: {RECORD} is damaged", shown(quarantine)))?;

    let mut report = Report::default();
    for entry in entries {
        if only.is_some_and(|p| p != entry.path) {
            continue;
        }
        let result = (|| {
            let (from, name) = source.parent_of(&entry.path)?;
            match from.file(name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false), // put back earlier
                other => other?,
            };
            let (to, _) = target.parent_of(&entry.path)?;
            transfer((&from, name), (&to, name), &entry.sha256).map(|()| true)
        })();
        match result {
            Ok(true) => report.moved.push(entry),
            Ok(false) if only.is_none() => {}
            Ok(false) => report.skipped.push((shown(&entry.path), "it was put back already".into())),
            Err(e) => report.skipped.push((shown(&entry.path), why(&e))),
        }
    }
    if let Some(only) = only.filter(|_| report.moved.is_empty() && report.skipped.is_empty()) {
        return Err(format!("{} is not in this quarantine", shown(only)).into());
    }
    Ok(report)
}

fn why(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound => "it, or its folder, is not there".into(),
        io::ErrorKind::AlreadyExists => "there is another file with that name".into(),
        io::ErrorKind::NotADirectory => "it is behind a link".into(),
        _ if error.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => "it is a link".into(),
        _ => error.to_string(),
    }
}

/// Names the programs that run as the owner of a file in `list`, such as the web
/// server of a site that is still online. Always empty where there is no `/proc`.
pub fn running(web: &Path, list: &Path) -> Result<BTreeSet<String>> {
    let source = Folder::open(web)?;
    let lines = read_lines(list)?;
    let owners: BTreeSet<u32> = lines
        .iter()
        .filter_map(|l| Entry::parse(l))
        .filter_map(|e| {
            let (folder, name) = source.parent_of(&e.path).ok()?;
            Some(folder.file(name).ok()?.metadata().ok()?.uid())
        })
        .filter(|&uid| uid != 0)
        .collect();
    let mut names = BTreeSet::new();
    for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let number = process.file_name().to_str().and_then(|n| n.parse::<u32>().ok());
        if number.is_some_and(|n| n != std::process::id())
            && process.metadata().is_ok_and(|m| owners.contains(&m.uid()))
            && let Ok(name) = fs::read(process.path().join("comm"))
        {
            names.insert(printable(name.trim_ascii_end()));
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn any_name_survives_the_list() {
        for name in [&b"a b.php"[..], b"t\tn\nr\r.php", b"\xff\\x41\\.php", "\u{e9}\\\\".as_bytes(), b"#x # y"] {
            let path = Path::new("dir").join(OsStr::from_bytes(name));
            let entry = Entry {
                rating: "HIGH".into(),
                replace: true,
                sha256: "a".repeat(64),
                path,
                reason: "Runs text\\as code".into(),
            };
            let line = entry.line();
            assert_eq!(line.matches('\n').count(), 1);
            assert_eq!(Entry::parse(line.trim_end_matches('\n')), Some(entry));
        }
    }

    #[test]
    fn unsafe_lines_are_refused() {
        let line = |path: &str| format!("HIGH\t-\t{}\t{path}\twhy", "0".repeat(64));
        assert!(Entry::parse(&line("a/b.php")).is_some());
        for path in ["", "/etc/passwd", "../a", "a/../../b", "a\\x00", "a\\q", "a\\x4"] {
            assert_eq!(Entry::parse(&line(path)), None, "{path}");
        }
        assert_eq!(Entry::parse("HIGH\t-\tabc\ta.php\twhy"), None);
        assert_eq!(Entry::parse("HIGH"), None);
        assert_eq!(Entry::parse(&line("a.php").replace("HIGH", "x")), None);
    }

    /// A web folder with one listed file in `dir`, and the list.
    fn listed() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let web = root.join("web");
        fs::create_dir_all(web.join("dir")).unwrap();
        fs::write(web.join("dir/a.php"), "bad").unwrap();
        fs::write(root.join("known"), "bad").unwrap();
        let mut list = List::new(&web).unwrap();
        assert_eq!(list.add_like(&root.join("known")).unwrap(), 1);
        list.save(&root.join("list")).unwrap();
        (temp, root, web)
    }

    #[test]
    fn moves_and_puts_back() {
        let (_temp, root, web) = listed();
        let (file, kept) = (web.join("dir/a.php"), root.join("q/files/dir/a.php"));
        fs::set_permissions(&file, Permissions::from_mode(0o444)).unwrap();
        let before = fs::metadata(&file).unwrap();
        let same = |path: &Path| {
            let meta = fs::metadata(path).unwrap();
            assert_eq!((meta.mode(), meta.modified().unwrap()), (before.mode(), before.modified().unwrap()));
            assert_eq!(fs::read(path).unwrap(), b"bad");
        };
        let report = store(&web, &root.join("list"), &root.join("q")).unwrap();
        assert_eq!((report.moved.len(), report.skipped.len()), (1, 0), "{report:?}");
        assert!(!file.exists());
        assert_eq!(fs::metadata(root.join("q")).unwrap().mode() & 0o777, 0o700);
        same(&kept);
        assert!(store(&web, &root.join("list"), &root.join("q")).is_err());

        // Never replaces what is there now.
        fs::write(&file, "new").unwrap();
        assert_eq!(restore(&web, &root.join("q"), None).unwrap().skipped.len(), 1);
        assert_eq!(fs::read(&file).unwrap(), b"new");
        fs::remove_file(&file).unwrap();
        assert!(restore(&web, &root.join("q"), Some(Path::new("other.php"))).is_err());
        assert_eq!(restore(&web, &root.join("q"), Some(&file)).unwrap().moved.len(), 1);
        same(&file);
        assert!(!kept.exists());
        let again = restore(&web, &root.join("q"), None).unwrap();
        assert_eq!((again.moved.len(), again.skipped.len()), (0, 0));
    }

    #[test]
    fn leaves_anything_unexpected_alone() {
        type Trick = fn(&Path, &Path); // the web folder, and the one around it
        let tricks: [(&str, Trick); 5] = [
            ("changed", |web, _| fs::write(web.join("dir/a.php"), "new").unwrap()),
            ("gone", |web, _| fs::remove_file(web.join("dir/a.php")).unwrap()),
            ("link", |web, root| {
                fs::remove_file(web.join("dir/a.php")).unwrap();
                symlink(root.join("known"), web.join("dir/a.php")).unwrap();
            }),
            ("folder link", |web, root| {
                fs::rename(web.join("dir"), root.join("elsewhere")).unwrap();
                symlink(root.join("elsewhere"), web.join("dir")).unwrap();
            }),
            ("folder", |web, _| {
                fs::remove_file(web.join("dir/a.php")).unwrap();
                fs::create_dir(web.join("dir/a.php")).unwrap();
            }),
        ];
        for (name, trick) in tricks {
            let (_temp, root, web) = listed();
            trick(&web, &root);
            let report = store(&web, &root.join("list"), &root.join("q")).unwrap();
            assert_eq!((report.moved.len(), report.skipped.len()), (0, 1), "{name}: {report:?}");
            assert_eq!(fs::read(root.join("known")).unwrap(), b"bad", "{name}");
            assert!(!root.join("q/files/dir/a.php").exists(), "{name}");
            assert!(name != "folder link" || root.join("elsewhere/a.php").exists());
        }
    }

    #[test]
    fn keeps_its_own_files_out_of_the_web_folder() {
        let (_temp, root, web) = listed();
        assert!(store(&web, &root.join("list"), &web.join("q")).is_err());
        symlink(&web, root.join("link")).unwrap();
        assert!(store(&web, &root.join("list"), &root.join("link/q")).is_err());
        assert!(!web.join("q").exists());
        let list = List::new(&web).unwrap();
        assert!(list.save(&web.join("list")).is_err() && list.save(&root.join("list")).is_err());
    }
}
