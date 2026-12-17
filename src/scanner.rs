//! Directory walk, worker threads and the checks run on each file.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use crate::flow::find_input_flows;
use crate::matcher::{LiteralSet, RegexSet, find_high_entropy_string};
use crate::official::Release;
use crate::php_structure::find_suspicious;
use crate::place::{self, Folders, Place};
use crate::platform;
use crate::rules::{self, Rule};
use crate::severity::{self, Severity, Sign};
use crate::whitelist::{Md5, Whitelist, md5};
use crate::Result;

#[derive(Debug, Clone)]
pub struct Options {
    /// Lowercase, with the dot.
    pub extensions: Vec<String>,
    pub ignore: Vec<Vec<u8>>,
    pub scan_everything: bool,
    pub follow_symlinks: bool,
    pub no_stop: bool,
    pub base64: bool,
    pub extra_check: bool,
    /// Also use the rules listed in `definitions/noisy.txt`.
    pub strict: bool,
    pub entropy_threshold: Option<f64>,
    pub structure: bool,
    /// Follow visitor input through each file's code.
    pub follow_input: bool,
    /// Use where a file is as evidence, and look for PHP in pictures.
    pub location: bool,
    /// Run every check on each file, and rate what they found together.
    pub rate: bool,
    /// Where to read signatures; `None` uses the ones in the binary.
    pub rules_dir: Option<PathBuf>,
    /// Larger files are reported as not scanned.
    pub max_bytes: u64,
    pub jobs: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            extensions: vec![".php".into()],
            ignore: vec![],
            scan_everything: false,
            follow_symlinks: false,
            no_stop: false,
            base64: false,
            extra_check: false,
            strict: false,
            entropy_threshold: None,
            structure: false,
            follow_input: false,
            location: false,
            rate: false,
            rules_dir: None,
            max_bytes: 64 << 20,
            jobs: thread::available_parallelism().map_or(1, |n| n.get()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub pattern: Vec<u8>,
    pub comment: Vec<u8>,
    /// 0 if the match is about the whole file.
    pub line: usize,
    pub sign: Sign,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Scanned {
        md5: Md5,
        /// See [`platform::changed`].
        changed: i64,
        whitelisted: bool,
        matches: Vec<Match>,
        /// `None` without `Options::rate`, or if nothing was found.
        severity: Option<Severity>,
        /// Checks abandoned because the file hit a resource limit.
        incomplete_checks: usize,
    },
    NotScanned(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResult {
    pub path: PathBuf,
    pub outcome: Outcome,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub directories: usize,
    pub files: usize,
    pub infected: usize,
    /// How many of them are rated high, medium and low.
    pub rated: [usize; 3],
    pub whitelisted: usize,
    /// Files and directories.
    pub not_scanned: usize,
    pub incomplete_checks: usize,
}

fn disguised() -> Match {
    Match {
        pattern: b"[place:disguised]".to_vec(),
        comment: b"# PHP code hidden in a file that should only hold a picture, font, sound or document".to_vec(),
        line: 0,
        sign: Sign::Strong,
    }
}

/// What a picture, stylesheet or other harmless kind of file really is, if not that.
fn really(content: &[u8]) -> Option<Match> {
    place::is_server_config(content).then(|| Match {
        comment: b"# Web server settings (.htaccess) disguised as another kind of file".to_vec(),
        ..disguised()
    })
}

impl Stats {
    pub fn add(&mut self, more: &Self) {
        self.directories += more.directories;
        self.files += more.files;
        self.infected += more.infected;
        self.whitelisted += more.whitelisted;
        self.not_scanned += more.not_scanned;
        self.incomplete_checks += more.incomplete_checks;
        for (total, more) in self.rated.iter_mut().zip(more.rated) {
            *total += more;
        }
    }
}

/// Unanchored glob: `*` is any run of bytes, `?` any one byte.
pub fn path_matches(path: &[u8], pattern: &[u8]) -> bool {
    // Greedy match of "*pattern*", going back to the last star on a mismatch.
    let pattern = [b"*", pattern, b"*"].concat();
    let (mut i, mut j, mut star, mut mark) = (0, 0, 0, 0);
    while i < path.len() {
        match pattern.get(j) {
            Some(b'*') => {
                star = j;
                mark = i;
                j += 1;
            }
            Some(&p) if p == b'?' || p == path[i] => {
                i += 1;
                j += 1;
            }
            _ => {
                j = star + 1;
                mark += 1;
                i = mark;
            }
        }
    }
    pattern[j..].iter().all(|&b| b == b'*')
}

pub struct Scanner {
    options: Options,
    whitelist: Whitelist,
    releases: Vec<Release>,
    literals: Vec<LiteralSet>,
    /// Our own rules; checked first because their comments say what was found.
    extra: Option<RegexSet>,
    regexes: Option<RegexSet>,
}

impl Scanner {
    pub fn new(options: Options, whitelist: Whitelist) -> Result<Self> {
        let dir = options.rules_dir.as_deref();
        let (literals, extra, regexes) = if options.base64 {
            let sets = [rules::BASE64_FUNCTIONS, rules::BASE64_KEYWORDS];
            let sets = sets.iter().map(|a| LiteralSet::new(a.rules(dir)?, false)).collect::<Result<_>>()?;
            (sets, None, None)
        } else {
            let noisy: HashSet<Vec<u8>> = match rules::NOISY.is_available(dir) {
                true => rules::NOISY.rules(dir)?.into_iter().map(|r| r.pattern).collect(),
                false => HashSet::new(),
            };
            let descriptions = rules::Descriptions::load(dir)?;
            let load = |asset: rules::Asset| -> Result<Vec<Rule>> {
                let mut rules = asset.rules(dir)?;
                rules.retain(|r| options.strict || !noisy.contains(&r.pattern));
                for rule in &mut rules {
                    if let Some(text) = descriptions.get(rule) {
                        rule.comment = text.clone();
                    }
                    let usual = if noisy.contains(&rule.pattern) { Sign::Weak } else { Sign::Medium };
                    rule.sign = Sign::of_rule(&rule.comment, usual);
                }
                Ok(rules)
            };
            let mut raw = load(rules::RAW)?;
            if options.extra_check {
                let extra = |p: &[u8]| Rule { pattern: p.to_vec(), comment: b"# ".to_vec(), sign: Sign::Weak };
                raw.extend([extra(b"googleBot"), extra(b"htaccess")]);
            }
            let sets = vec![LiteralSet::new(raw, false)?, LiteralSet::new(load(rules::IRAW)?, true)?];
            let extra = match rules::EXTRA_REGEX.is_available(dir) {
                true => {
                    let mut rules = rules::EXTRA_REGEX.rules(dir)?;
                    for rule in &mut rules {
                        rule.sign = Sign::of_rule(&rule.comment, Sign::Strong);
                    }
                    Some(RegexSet::new(rules)?)
                }
                false => None,
            };
            (sets, extra, Some(RegexSet::new(load(rules::REGEX)?)?))
        };
        Ok(Self { options, whitelist, releases: vec![], literals, extra, regexes })
    }

    /// Also compares files with the official ones, and skips those that are unmodified.
    pub fn with_releases(mut self, releases: Vec<Release>) -> Self {
        self.whitelist.add_hashes(releases.iter().flat_map(|r| r.files.values().copied()));
        self.releases = releases;
        self
    }

    /// Runs every enabled check on `content`.
    pub fn scan_content(&self, content: &[u8], changed: i64) -> Outcome {
        let hash = md5(content);
        if self.whitelist.contains(&hash) {
            return Outcome::Scanned { md5: hash, changed, whitelisted: true, matches: vec![], severity: None, incomplete_checks: 0 };
        }

        let no_stop = self.options.no_stop || self.options.rate;
        // Offsets at first; turned into line numbers together at the end.
        let mut matches: Vec<Match> = Vec::new();
        let mut record = |rule: &Rule, offset: usize| {
            matches.push(Match {
                pattern: rule.pattern.clone(),
                comment: rule.comment.clone(),
                line: offset,
                sign: rule.sign,
            });
            if no_stop { ControlFlow::Continue(()) } else { ControlFlow::Break(()) }
        };

        let mut found = false;
        let mut incomplete_checks = 0;
        if let Some(set) = &self.extra {
            incomplete_checks += set.find(content, &mut |r, at| {
                found = true;
                record(r, at)
            });
        }
        for set in &self.literals {
            if !found || no_stop {
                set.find(content, &mut |r, at| {
                    found = true;
                    record(r, at)
                });
            }
        }
        if let Some(set) = &self.regexes
            && (!found || no_stop)
        {
            incomplete_checks += set.find(content, &mut record);
        }
        if self.options.follow_input && (matches.is_empty() || no_stop) {
            let limit = if no_stop { usize::MAX } else { 1 };
            let (hits, complete) = find_input_flows(content, self.options.strict);
            incomplete_checks += usize::from(!complete && (no_stop || hits.is_empty()));
            matches.extend(hits.into_iter().take(limit).map(|hit| Match {
                pattern: format!("[input:{}]", hit.kind).into(),
                comment: [b"# ", &hit.detail[..]].concat(),
                line: hit.offset,
                sign: Sign::of_input(hit.kind),
            }));
        }
        if let Some(threshold) = self.options.entropy_threshold
            && (matches.is_empty() || no_stop)
            && let Some((entropy, offset)) = find_high_entropy_string(content, threshold)
        {
            matches.push(Match {
                pattern: format!("[entropy:{}]", (entropy * 100.0).round() / 100.0).into(),
                comment: "# High-entropy string literal — possible obfuscation/encoding".into(),
                line: offset,
                sign: Sign::Weak,
            });
        }
        if self.options.structure && (matches.is_empty() || no_stop) {
            let limit = if no_stop { usize::MAX } else { 1 };
            let (hits, complete) = find_suspicious(content);
            incomplete_checks += usize::from(!complete && (no_stop || hits.is_empty()));
            matches.extend(hits.into_iter().take(limit).map(|hit| Match {
                pattern: format!("[ast:{}]", hit.kind).into(),
                comment: [b"# ", &hit.detail[..]].concat(),
                line: hit.offset,
                sign: Sign::Weak,
            }));
        }
        // Someone has to look at the file anyway, so what was not checked matters less.
        if self.options.rate && !self.options.no_stop && !matches.is_empty() {
            incomplete_checks = 0;
        }
        let mut order: Vec<usize> = (0..matches.len()).collect();
        order.sort_unstable_by_key(|&i| matches[i].line);
        let (mut line, mut from) = (1, 0);
        for i in order {
            let offset = matches[i].line;
            line += content[from..offset].iter().filter(|&&b| b == b'\n').count();
            from = offset;
            matches[i].line = line;
        }
        Outcome::Scanned { md5: hash, changed, whitelisted: false, matches, severity: None, incomplete_checks }
    }

    /// Looks for PHP at both ends of a picture or similar file.
    fn scan_media(&self, path: &Path) -> io::Result<Outcome> {
        let mut file = platform::open(path, self.options.follow_symlinks)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        let size = place::MEDIA_BYTES;
        let mut content = Vec::new();
        (&mut file).take(size).read_to_end(&mut content)?;
        if meta.len() > size {
            file.seek(SeekFrom::Start(meta.len().saturating_sub(size).max(size)))?;
            file.take(size).read_to_end(&mut content)?;
        }
        let found = place::code_in_media(&content).map(|_| disguised()).or_else(|| really(&content));
        Ok(Outcome::Scanned {
            md5: md5(&content),
            changed: platform::changed(&meta),
            whitelisted: false,
            severity: found.as_ref().filter(|_| self.options.rate).map(|_| Severity::High),
            matches: found.into_iter().collect(),
            incomplete_checks: 0,
        })
    }

    /// Only looks at how a stylesheet or script for the browser starts. Returns `None`
    /// if that shows it to be something else, which needs a full scan.
    fn scan_style(&self, path: &Path) -> io::Result<Option<Outcome>> {
        let file = platform::open(path, self.options.follow_symlinks)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        let mut start = Vec::new();
        file.take(512).read_to_end(&mut start)?;
        if place::is_php(&start) || place::is_server_config(&start) {
            return Ok(None);
        }
        Ok(Some(Outcome::Scanned {
            md5: md5(&start),
            changed: platform::changed(&meta),
            whitelisted: false,
            severity: None,
            matches: vec![],
            incomplete_checks: 0,
        }))
    }

    pub fn scan_file(&self, path: &Path) -> Outcome {
        self.scan_file_in(path, &Place::default())
    }

    fn scan_file_in(&self, path: &Path, place: &Place) -> Outcome {
        let name = path.file_name().unwrap_or_default().as_encoded_bytes();
        if self.is_media(name) && !self.is_wanted(name) {
            return self.scan_media(path).unwrap_or_else(|e| Outcome::NotScanned(e.to_string()));
        }
        if self.is_style(name) && !self.is_wanted(name) {
            match self.scan_style(path) {
                Ok(None) => {}
                Ok(Some(outcome)) => return outcome,
                Err(e) => return Outcome::NotScanned(e.to_string()),
            }
        }
        let read = || -> io::Result<(Vec<u8>, i64)> {
            let max = self.options.max_bytes;
            let too_big = || io::Error::other(format!("larger than --max-size ({} MB)", max >> 20));
            let file = platform::open(path, self.options.follow_symlinks)?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::other("not a regular file"));
            }
            if meta.len() > max {
                return Err(too_big());
            }
            let mut content = Vec::with_capacity(meta.len() as usize + 1);
            file.take(max + 1).read_to_end(&mut content)?;
            if content.len() as u64 > max {
                return Err(too_big());
            }
            Ok((content, platform::changed(&meta)))
        };
        // A bug triggered by one hostile file must not end the whole scan.
        let scan = || {
            read().map(|(content, changed)| {
                let mut outcome = self.scan_content(&content, changed);
                // Shown even with a signature match: the two together are close to proof.
                // Every release is asked, so a fake install inside a real one hides nothing.
                if let Outcome::Scanned { whitelisted: false, matches, severity, .. } = &mut outcome {
                    self.add_place(name, place, &content, matches);
                    matches.extend(self.releases.iter().find_map(|r| r.check(path, &content)));
                    if self.options.rate {
                        *severity = severity::rate(matches, place);
                    }
                }
                outcome
            })
        };
        match catch_unwind(AssertUnwindSafe(scan)) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => Outcome::NotScanned(e.to_string()),
            Err(_) => Outcome::NotScanned("internal error while scanning".into()),
        }
    }

    /// Adds what the file's place says about it.
    fn add_place(&self, name: &[u8], place: &Place, content: &[u8], matches: &mut Vec<Match>) {
        if !self.options.location {
            return;
        }
        let rate = self.options.rate; // needs every sign, and adds the place itself
        if let Some(first) = matches.first_mut().filter(|_| !rate) {
            if let Some(why) = place.why() {
                first.comment.extend_from_slice(format!("; {why}").as_bytes());
            }
            return;
        }
        if name.to_ascii_lowercase().ends_with(b".ico") {
            matches.extend(place::code_in_media(content).map(|_| disguised()));
        }
        if place::has_extension(name, place::STYLES) {
            matches.extend(really(content));
        }
        if let Some(found) = place.check(name, content).filter(|f| f.sign != Sign::Place || matches.is_empty()) {
            matches.push(Match {
                pattern: format!("[place:{}]", found.kind).into(),
                comment: format!("# {}", found.detail).into(),
                line: content[..found.offset].iter().filter(|&&b| b == b'\n').count() + 1,
                sign: found.sign,
            });
        }
    }

    fn is_media(&self, name: &[u8]) -> bool {
        self.options.location && place::has_extension(name, place::MEDIA)
    }

    fn is_style(&self, name: &[u8]) -> bool {
        self.options.location && place::has_extension(name, place::STYLES)
    }

    fn is_ignored(&self, path: &Path) -> bool {
        let path = platform::with_slashes(path.as_os_str().as_encoded_bytes());
        self.options.ignore.iter().any(|p| path_matches(&path, &platform::with_slashes(p)))
    }

    fn is_wanted(&self, name: &[u8]) -> bool {
        self.options.scan_everything
            || name.iter().rposition(|&b| b == b'.').is_some_and(|dot| {
                self.options.extensions.iter().any(|e| name[dot..].eq_ignore_ascii_case(e.as_bytes()))
            })
    }

    /// Lists the files to scan, in a stable order.
    fn collect(
        &self,
        roots: &[PathBuf],
        skip: &HashSet<PathBuf>,
        stats: &mut Stats,
        on_result: &mut dyn FnMut(FileResult) -> Result<()>,
    ) -> Result<Vec<(PathBuf, Arc<Place>)>> {
        let follow = self.options.follow_symlinks;
        let mut files = Vec::new();
        let mut visited = HashSet::new(); // breaks symlink loops
        let nowhere = Arc::new(Place::default());
        for root in roots {
            let meta = fs::metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
            if !meta.is_dir() {
                files.push((root.clone(), nowhere.clone())); // named explicitly, so any extension will do
                continue;
            }
            let mut folders = Folders::new(root);
            let mut with_files = Vec::new(); // folders with a file to scan
            let mut found = Vec::new(); // files, and their folder's index in `with_files`
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if follow && !dir.canonicalize().is_ok_and(|real| visited.insert(real)) {
                    continue;
                }
                let entries = fs::read_dir(&dir).and_then(|d| d.collect::<io::Result<Vec<_>>>());
                let mut entries = match entries {
                    Ok(entries) => entries,
                    Err(e) => {
                        stats.not_scanned += 1;
                        on_result(FileResult { path: dir, outcome: Outcome::NotScanned(e.to_string()) })?;
                        continue;
                    }
                };
                stats.directories += 1;
                entries.sort_unstable_by_key(|e| e.file_name());
                let mut here = Vec::new();
                let folder = with_files.len();

                let mut subdirs = Vec::new();
                for entry in entries {
                    let path = entry.path();
                    if self.is_ignored(&path) || skip.contains(&path) {
                        continue;
                    }
                    let kind = match entry.file_type() {
                        Ok(t) if t.is_symlink() && !follow => continue,
                        Ok(t) if t.is_symlink() => fs::metadata(&path).map(|m| m.file_type()),
                        other => other,
                    };
                    match kind {
                        Ok(t) if t.is_dir() => subdirs.push(path),
                        Ok(t) if t.is_file() => {
                            let name = entry.file_name();
                            let n = name.as_encoded_bytes();
                            if self.is_wanted(n) || self.is_media(n) || self.is_style(n) {
                                found.push((path, folder));
                            }
                            here.push(name);
                        }
                        _ => {} // sockets, devices, dangling links, other extensions
                    }
                }
                if self.options.location {
                    folders.add(&dir, here.iter().map(|n| n.as_encoded_bytes()));
                }
                if found.last().is_some_and(|(_, f)| *f == folder) {
                    with_files.push(dir);
                }
                stack.extend(subdirs.into_iter().rev());
            }
            let place = |dir: &PathBuf| match self.options.location {
                true => Arc::new(folders.place(dir)),
                false => nowhere.clone(),
            };
            let places: Vec<_> = with_files.iter().map(place).collect();
            files.extend(found.into_iter().map(|(path, folder)| (path, places[folder].clone())));
        }
        Ok(files)
    }

    /// Scans every path. `on_result` runs on the calling thread and sees files
    /// in the same order however many jobs there are. An error from it stops
    /// the scan.
    pub fn run(&self, roots: &[PathBuf], on_result: impl FnMut(FileResult) -> Result<()>) -> Result<Stats> {
        self.run_except(roots, &HashSet::new(), on_result)
    }

    /// The same, leaving out the paths in `skip`.
    pub fn run_except(
        &self,
        roots: &[PathBuf],
        skip: &HashSet<PathBuf>,
        mut on_result: impl FnMut(FileResult) -> Result<()>,
    ) -> Result<Stats> {
        let mut stats = Stats::default();
        let files = self.collect(roots, skip, &mut stats, &mut on_result)?;
        let next = AtomicUsize::new(0);
        let (sender, receiver) = mpsc::channel();

        thread::scope(|scope| {
            for _ in 0..self.options.jobs.clamp(1, files.len().max(1)) {
                let (sender, files, next) = (sender.clone(), &files, &next);
                scope.spawn(move || {
                    while let Some((i, (path, place))) = {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        files.get(i).map(|p| (i, p))
                    } {
                        // Sending fails once the receiver is gone: time to stop.
                        if sender.send((i, self.scan_file_in(path, place))).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(sender);

            let mut waiting = BTreeMap::new(); // finished out of order
            let mut emitted = 0;
            for (i, outcome) in receiver {
                waiting.insert(i, outcome);
                while let Some(outcome) = waiting.remove(&emitted) {
                    stats.files += 1;
                    match &outcome {
                        Outcome::NotScanned(_) => stats.not_scanned += 1,
                        Outcome::Scanned { whitelisted, matches, severity, incomplete_checks, .. } => {
                            if let Some(severity) = severity {
                                stats.rated[Severity::High as usize - *severity as usize] += 1;
                            }
                            stats.whitelisted += usize::from(*whitelisted);
                            stats.infected += usize::from(!matches.is_empty());
                            stats.incomplete_checks += incomplete_checks;
                        }
                    }
                    on_result(FileResult { path: files[emitted].0.clone(), outcome })?;
                    emitted += 1;
                }
            }
            Ok(stats)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_globs_are_unanchored() {
        for (path, pattern, want) in [
            ("/a/cache/x.php", "/cache", true),
            ("/a/wp-cache.php", "??-cache.php", true),
            ("/a/b/c.php", "a*c.p", true),
            ("/a/b.php", "cache*", false),
            ("/a/bxphp", "b.php", false),
            ("", "a", false),
        ] {
            assert_eq!(path_matches(path.as_bytes(), pattern.as_bytes()), want, "{path} {pattern}");
        }
    }

    #[test]
    fn strict_adds_the_noisy_rules() {
        for (strict, want) in [(false, 0), (true, 1)] {
            let options = Options { strict, ..Options::default() };
            let scanner = Scanner::new(options, Whitelist::default()).unwrap();
            let Outcome::Scanned { matches, .. } = scanner.scan_content(b"<?php echo php_uname();", 0) else { panic!() };
            assert_eq!(matches.len(), want);
        }
    }

    #[test]
    fn content_outcomes() {
        let mut whitelist = Whitelist::default();
        whitelist.add_lines(b"900150983cd24fb0d6963f7d28e17f72");
        let scanner = Scanner::new(Options::default(), whitelist).unwrap();
        let scan = |text: &[u8]| match scanner.scan_content(text, 0) {
            Outcome::Scanned { whitelisted, matches, .. } => (whitelisted, matches),
            other => panic!("{other:?}"),
        };
        assert_eq!(scan(b"abc"), (true, vec![]));
        assert_eq!(scan(b"<?php echo 1;"), (false, vec![]));
        let (_, matches) = scan(b"<?php\n@eval($_POST['x']);");
        assert_eq!((matches.len(), matches[0].line), (1, 2));
        assert_eq!(matches[0].comment, b"# Request data run as code or as a shell command");
    }
}
