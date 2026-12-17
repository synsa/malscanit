use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};

use malscanit::report::{self, local_time, printable, render};
use malscanit::scanner::{self, Outcome, Scanner, Stats};
use malscanit::site::Site;
use malscanit::whitelist::{self, Whitelist};
use malscanit::{Result, platform, rules, site};

const CLEAN: u8 = 0;
const INFECTED: u8 = 1;
const FAILED: u8 = 2;

/// Scan websites for PHP malware and web shells.
#[derive(Parser)]
#[command(version = env!("MALSCANIT_VERSION"), after_help = "Exit status: 0 clean, 1 malware found, 2 error or incomplete scan\n\n\
    Scanning never changes anything. To move what was found out of a site, see: malscanit quarantine --help")]
struct Args {
    /// Directories or files to scan
    paths: Vec<OsString>,
    /// Directory or file to scan (repeatable)
    #[arg(short, long, value_name = "PATH")]
    directory: Vec<OsString>,
    /// Full check of a customer's website: the recommended settings in one option
    ///
    /// Works on any PHP site, including custom ones. Scans every file type that
    /// can run or affect PHP, uses the combined whitelist, and shows only problems,
    /// with the reason and line. If it finds WordPress, it also compares that with
    /// the official files. Carries on if a download fails.
    #[arg(long)]
    site: bool,
    /// Scan every folder directly inside PATH as a site of its own
    ///
    /// For a folder that holds several sites, such as /user/web. Shows the worst site
    /// first. With --save, each report goes in its site's folder, or all of them in
    /// DIR with --save=DIR.
    #[arg(long)]
    each: bool,
    /// Extension to scan (repeatable) [default: .php]
    #[arg(short, long, value_name = "EXT")]
    extension: Vec<String>,
    /// Scan all files, whatever their extension
    #[arg(short = 'E', long)]
    scan_everything: bool,
    /// Skip paths matching a glob (repeatable)
    #[arg(short, long, value_name = "GLOB")]
    ignore: Vec<OsString>,
    /// Follow symlinks
    #[arg(short = 'l', long)]
    follow_symlink: bool,
    /// Report files larger than this many MB as not scanned
    #[arg(long, value_name = "MB", default_value_t = 64, value_parser = clap::value_parser!(u64).range(1..=65536))]
    max_size: u64,
    /// Worker threads [default: one per CPU]
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=1024))]
    jobs: Option<u16>,

    /// Scan for base64-encoded PHP names instead
    #[arg(short, long, help_heading = "Detection")]
    base64: bool,
    /// Also flag googleBot and htaccess
    #[arg(short = 'x', long, help_heading = "Detection")]
    extra_check: bool,
    /// Also use rules that often match ordinary code
    #[arg(long, help_heading = "Detection")]
    strict: bool,
    /// Report every match, not just the first
    #[arg(short = 's', long, help_heading = "Detection")]
    no_stop: bool,
    /// Flag high-entropy string literals
    #[arg(long, help_heading = "Detection")]
    entropy: bool,
    /// Bits per byte; implies --entropy [default: 5.3]
    #[arg(long, value_name = "BITS", help_heading = "Detection")]
    entropy_threshold: Option<f64>,
    /// Flag eval, $f(), create_function, assert and preg_replace /e
    #[arg(long, help_heading = "Detection")]
    ast: bool,
    /// Follow visitor input through the code to where it is run or saved; part of --site
    #[arg(long, help_heading = "Detection")]
    follow_input: bool,
    /// Use where files are as evidence, and find PHP hidden in pictures; part of --site
    #[arg(long, help_heading = "Detection")]
    location: bool,
    /// Rate each file HIGH, MEDIUM or LOW from all that was found in it, worst first; part of --site
    #[arg(long, help_heading = "Detection")]
    rate: bool,
    /// Read definitions/, base64_patterns/ and whitelist.txt from here
    #[arg(long, value_name = "DIR", help_heading = "Detection")]
    rules_dir: Option<PathBuf>,

    /// Skip unmodified WordPress core files (checksums from api.wordpress.org)
    #[arg(short = 'j', long, value_name = "VERSION", help_heading = "Whitelists")]
    wordpress_version: Option<String>,
    /// Use the scr34m open-source database
    #[arg(long, help_heading = "Whitelists")]
    combined_whitelist: bool,
    /// Extra MD5 list (repeatable)
    #[arg(long, value_name = "FILE", help_heading = "Whitelists")]
    custom_whitelist: Vec<PathBuf>,

    /// Same as -m -c -p -t
    #[arg(short, long, help_heading = "Output")]
    all_output: bool,
    /// Show the MD5
    #[arg(short = 'm', long, help_heading = "Output")]
    checksum: bool,
    /// Show the matched rule's comment
    #[arg(short, long, help_heading = "Output")]
    comment: bool,
    /// Show the matched rule
    #[arg(short, long, help_heading = "Output")]
    pattern: bool,
    /// Show when the file last changed
    #[arg(short, long, help_heading = "Output")]
    time: bool,
    /// Show the matching line
    #[arg(short = 'L', long, help_heading = "Output")]
    line_number: bool,
    /// Hide OK results
    #[arg(short = 'k', long, help_heading = "Output")]
    hide_ok: bool,
    /// Hide ER results
    #[arg(short = 'r', long, help_heading = "Output")]
    hide_err: bool,
    /// Hide WL results
    #[arg(short = 'w', long, help_heading = "Output")]
    hide_whitelist: bool,
    /// %S status %T time %M md5 %F file %P pattern %C comment %L line %R rating
    #[arg(short, long, value_name = "FORMAT", allow_hyphen_values = true, help_heading = "Output")]
    output_format: Option<String>,
    /// One JSON object per file; statistics go to stderr
    #[arg(long, help_heading = "Output")]
    json: bool,
    /// Save the results in a file instead of showing them
    ///
    /// Without a name, saves to scan_results-<date>.txt in the current folder,
    /// replacing an earlier one from the same day. If FILE is a folder, saves there
    /// as scan_results-<site>-<date>.txt.
    #[arg(long, value_name = "FILE", num_args = 0..=1, require_equals = true, default_missing_value = "", help_heading = "Output")]
    save: Option<OsString>,
    /// Never use color
    #[arg(short, long, help_heading = "Output")]
    no_color: bool,
    /// No statistics
    #[arg(long, help_heading = "Output")]
    disable_stats: bool,
}

/// Move files that a scan finds out of a web folder, and back. Nothing is deleted.
///
/// First `list`, which changes nothing in the web folder. Read and edit the list: a line
/// that starts with # is left alone. HIGH files are on, and MEDIUM and LOW ones are off.
/// Then `move`. Block visitors first if you can, or malware can come back meanwhile.
#[derive(Parser)]
#[command(name = "malscanit quarantine", bin_name = "malscanit quarantine")]
enum Quarantine {
    /// Scan WEB as --site does, and write what would move to a new file
    List {
        /// WEB holds several sites, such as /user/web
        #[arg(long)]
        each: bool,
        /// Also list every file identical to FILE, which you know is bad (repeatable)
        #[arg(long, value_name = "FILE")]
        like: Vec<PathBuf>,
        /// Folder to scan
        web: PathBuf,
        /// File to create, outside WEB
        list: PathBuf,
    },
    /// Move the files in LIST that have not changed since
    Move {
        /// The same folder as for list
        web: PathBuf,
        /// What list wrote
        list: PathBuf,
        /// Folder to create, outside WEB; only you can open it
        quarantine: PathBuf,
    },
    /// Put files back, without replacing any that are there now
    Undo {
        /// The same folder as for list
        web: PathBuf,
        /// The folder that move created
        quarantine: PathBuf,
        /// Only this file, as a path in WEB
        file: Option<PathBuf>,
    },
}

/// Expands `{a,b}` and wildcards in a path that does not exist as written.
fn expand(arg: &OsString) -> Result<Vec<PathBuf>> {
    fn braces(s: &str) -> Vec<String> {
        if let Some(open) = s.rfind('{')
            && let Some(len) = s[open..].find('}')
        {
            let (head, tail) = (&s[..open], &s[open + len + 1..]);
            let options = s[open + 1..open + len].split(',');
            return options.flat_map(|o| braces(&format!("{head}{o}{tail}"))).collect();
        }
        vec![s.to_string()]
    }
    let mut found = Vec::new();
    if let Some(s) = arg.to_str()
        && s.contains('{')
        && !Path::new(arg).exists()
    {
        for pattern in braces(s) {
            found.extend(glob::glob(&pattern)?.filter_map(|p| p.ok()));
        }
    }
    if found.is_empty() {
        found.push(arg.into());
    }
    found.iter().map(|p| platform::full_path(p).map_err(|e| format!("{}: {e}", p.display()).into())).collect()
}

/// A file that takes its final name once it is complete. It replaces whatever has that
/// name, so a link left in a customer's folder cannot make us overwrite another file.
struct Saved {
    path: PathBuf,
    temporary: PathBuf,
}

impl Saved {
    fn create(path: &Path) -> Result<(Self, File)> {
        let describe = |e: io::Error| format!("cannot save to {}: {e}", path.display());
        if path.is_dir() {
            return Err(format!("cannot save to {}: it is a folder", path.display()).into());
        }
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(format!(".{}.tmp", std::process::id()));
        // Fails if the name is taken, even by a link.
        let file = File::options().write(true).create_new(true).open(&temporary).map_err(describe)?;
        Ok((Self { path: path.into(), temporary: temporary.into() }, file))
    }

    fn finish(self) -> Result<PathBuf> {
        fs::rename(&self.temporary, &self.path).map_err(|e| format!("cannot save to {}: {e}", self.path.display()))?;
        Ok(self.path.clone())
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary); // already gone if it was renamed
    }
}

/// What to scan.
enum Targets {
    Together(Vec<PathBuf>),
    Each(Vec<Site>),
}

fn run(args: Args) -> Result<u8> {
    let (job, targets) = prepare(args)?;
    match targets {
        Targets::Together(roots) => job.run_one(&roots),
        Targets::Each(sites) => job.run_each(sites),
    }
}

fn prepare(args: Args) -> Result<(Job, Targets)> {
    let mut roots = Vec::new();
    for arg in args.directory.iter().chain(&args.paths) {
        roots.extend(expand(arg)?);
    }

    let rules_dir = args.rules_dir.as_deref();
    let mut whitelist = Whitelist::default();
    whitelist.add_lines(&rules::WHITELIST.read(rules_dir)?);
    for file in &args.custom_whitelist {
        whitelist.add_lines(&fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?);
    }
    if let Some(version) = &args.wordpress_version {
        whitelist.add_hashes(whitelist::wordpress_files(version, "en_US")?.into_values());
    }
    let mut sites = Vec::new();
    if args.each {
        if args.save.as_ref().is_some_and(|n| {
            !n.is_empty() && !Path::new(n).is_dir() && Path::new(n).file_name() != Some(n)
        }) {
            return Err("with --each, --save=FILE must be a folder that exists, or a name without a folder".into());
        }
        for root in &roots {
            sites.extend(site::sites(root, args.follow_symlink).map_err(|e| format!("{}: {e}", shown(root)))?);
        }
        roots = sites.iter().filter(|s| s.skip.is_empty()).map(|s| s.root.clone()).collect();
    }
    let releases = if args.site { site::releases(&roots) } else { vec![] };
    if args.combined_whitelist || args.site {
        match whitelist.add_combined() {
            Ok(added) => eprintln!("Combined whitelist: {added} hashes added"),
            Err(e) if !args.combined_whitelist => eprintln!("Warning: {e}. Expect more false alarms."),
            Err(e) => return Err(e),
        }
    }

    let rate = args.rate || args.site;
    let defaults = scanner::Options::default();
    let options = scanner::Options {
        extensions: if args.extension.is_empty() && args.site {
            site::EXTENSIONS.map(String::from).to_vec()
        } else if args.extension.is_empty() {
            defaults.extensions
        } else {
            args.extension.iter().map(|e| format!(".{}", e.trim_start_matches('.')).to_ascii_lowercase()).collect()
        },
        ignore: args.ignore.into_iter().map(OsString::into_encoded_bytes).filter(|p| !p.is_empty()).collect(),
        scan_everything: args.scan_everything,
        follow_symlinks: args.follow_symlink,
        no_stop: args.no_stop,
        base64: args.base64,
        extra_check: args.extra_check,
        strict: args.strict,
        entropy_threshold: args.entropy_threshold.or(args.entropy.then_some(5.3)),
        structure: args.ast,
        follow_input: args.follow_input || args.site,
        location: args.location || args.site,
        rate,
        rules_dir: args.rules_dir,
        max_bytes: args.max_size << 20,
        jobs: args.jobs.map_or(defaults.jobs, usize::from),
    };
    let terminal = args.save.is_none() && io::stdout().is_terminal();
    let output = report::Options {
        checksum: args.checksum || args.all_output,
        comment: args.comment || args.all_output || args.site,
        pattern: args.pattern || args.all_output,
        time: args.time || args.all_output,
        line_number: args.line_number || args.site,
        hide_ok: args.hide_ok || args.site,
        hide_err: args.hide_err,
        hide_whitelist: args.hide_whitelist || args.site,
        color: terminal && !args.no_color && platform::has_color(),
        json: args.json,
        plain_paths: args.site,
        one_line: rate && !args.no_stop,
        site: None,
        format: args.output_format,
    };

    let job = Job {
        scanner: Scanner::new(options, whitelist)?.with_releases(releases),
        output,
        rate,
        terminal,
        stats: !args.disable_stats,
        save: args.save,
    };
    Ok((job, if args.each { Targets::Each(sites) } else { Targets::Together(roots) }))
}

/// What to do for each site, or for everything at once.
struct Job {
    scanner: Scanner,
    output: report::Options,
    rate: bool,
    terminal: bool,
    stats: bool,
    save: Option<OsString>,
}

impl Job {
    /// Scans `roots` as one site and writes the report to `out`.
    fn report(
        &self,
        roots: &[PathBuf],
        skip: &HashSet<PathBuf>,
        output: &report::Options,
        out: &mut dyn Write,
    ) -> Result<Stats> {
        let now = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let (started, clock) = (now(), Instant::now());
        let mut rated = Vec::new();
        let stats = self.scanner.run_except(roots, skip, |result| {
            let text = render(&result, output);
            if self.rate && !output.json {
                // The worst first, and files that could not be read last.
                let severity = match &result.outcome {
                    Outcome::Scanned { severity, .. } => *severity,
                    Outcome::NotScanned(_) => None,
                };
                if !text.is_empty() {
                    rated.push((severity, text));
                }
                return Ok(());
            }
            out.write_all(text.as_bytes())?;
            if self.terminal {
                out.flush()?;
            }
            Ok(())
        })?;
        rated.sort_by_key(|(severity, _)| std::cmp::Reverse(*severity)); // equal ones stay in order
        for (_, text) in rated {
            out.write_all(text.as_bytes())?;
        }

        // `run_each` shows its own totals.
        if self.stats && (output.site.is_none() || self.save.is_some()) {
            let stamp = |t| local_time(t, "%Y-%m-%d %H:%M:%S");
            let bases: Vec<_> = roots.iter().map(|p| shown(p)).collect();
            let mut text = format!(
                "Start time: {}\nEnd time: {}\nTotal execution time: {:.2}s\nBase directory: {}\n\
                 Total directories scanned: {}\nTotal files scanned: {}\nTotal malware identified: {}\n",
                stamp(started),
                stamp(now()),
                clock.elapsed().as_secs_f64(),
                bases.join(", "),
                stats.directories,
                stats.files,
                stats.infected,
            );
            if self.rate {
                let [high, medium, low] = stats.rated;
                text += &format!("Rated high: {high}, medium: {medium}, low: {low}\n");
            }
            if stats.whitelisted > 0 {
                text += &format!("Total whitelisted: {}\n", stats.whitelisted);
            }
            if output.json { eprint!("{text}") } else { out.write_all(text.as_bytes())? }
        }
        Ok(stats)
    }

    /// Scans one site and saves its report as `name`.
    fn save(
        &self,
        name: &Path,
        roots: &[PathBuf],
        skip: &HashSet<PathBuf>,
        output: &report::Options,
    ) -> Result<(Stats, PathBuf)> {
        let (saved, file) = Saved::create(name)?;
        let mut out = BufWriter::new(file);
        let stats = self.report(roots, skip, output, &mut out)?;
        if !output.json {
            out.write_all(warnings(&stats).as_bytes())?;
        }
        out.flush()?;
        drop(out); // Windows cannot rename an open file
        if stats.files == 0 && !skip.is_empty() {
            return Ok((stats, saved.path.clone())); // nothing outside the sites, so no report
        }
        Ok((stats, saved.finish()?))
    }

    fn run_one(&self, roots: &[PathBuf]) -> Result<u8> {
        let stats = match &self.save {
            Some(name) => {
                let (stats, path) = self.save(&save_to(name, &roots[0], false), roots, &HashSet::new(), &self.output)?;
                eprintln!("{}\nResults saved to {}", self.found(&stats), path.display());
                stats
            }
            None => {
                let mut out = BufWriter::new(io::stdout().lock());
                let stats = self.report(roots, &HashSet::new(), &self.output, &mut out)?;
                out.flush()?;
                stats
            }
        };
        eprint!("{}", warnings(&stats));
        Ok(status(&stats, false))
    }

    /// Scans every site by itself. Shows the worst site first, or with `--save` puts
    /// each report in its site's folder and shows one line for each.
    fn run_each(&self, sites: Vec<Site>) -> Result<u8> {
        let mut done = Vec::new();
        let mut total = Stats::default();
        let mut failed = false;
        let folder = self.save.as_deref().map(Path::new).filter(|f| f.is_dir());
        let mut used = HashSet::new();
        for (i, Site { root, skip }) in sites.iter().enumerate() {
            let name = if skip.is_empty() { shown(root) } else { format!("{} (outside its sites)", shown(root)) };
            eprintln!("Scanning {} of {}: {name}", i + 1, sites.len());
            let output = report::Options { site: Some(shown(root)), ..self.output.clone() };
            let roots = [root.clone()];
            let mut text = Vec::new();
            let result = match &self.save {
                Some(file) if folder.is_some() => {
                    // Two sites in different places can have the same name.
                    let first = save_to(file, root, !skip.is_empty());
                    let numbered = (2..).map(|n| first.with_extension(format!("{n}.txt")));
                    let mut names = std::iter::once(first.clone()).chain(numbered);
                    let path = names.find(|path| used.insert(path.clone())).expect("the numbers never end");
                    self.save(&path, &roots, skip, &output).map(|(stats, _)| stats)
                }
                Some(file) => self.save(&root.join(saved_name(file)), &roots, skip, &output).map(|(stats, _)| stats),
                None => self.report(&roots, skip, &output, &mut text),
            };
            // One bad site must not stop the rest.
            match result {
                Ok(stats) => {
                    total.add(&stats);
                    if stats.files + stats.not_scanned == 0 && !skip.is_empty() {
                        continue; // nothing outside the sites
                    }
                    done.push((name, stats, text));
                }
                Err(e) => {
                    failed = true;
                    eprintln!("Error: {name} was not scanned: {e}");
                }
            }
        }

        done.sort_by_key(|(_, s, _)| std::cmp::Reverse((s.rated, s.infected))); // equal ones stay in order
        let mut out = BufWriter::new(io::stdout().lock());
        for (name, stats, text) in &done {
            let line = format!("# SITE # {name} # {}\n", self.found(stats));
            if self.output.json { eprint!("{line}") } else { out.write_all(line.as_bytes())? }
            out.write_all(text)?;
            if !text.is_empty() && !self.output.json {
                out.write_all(b"\n")?;
            }
        }
        out.flush()?;
        if let Some(folder) = folder {
            eprintln!("The reports were saved in {}", folder.display());
        } else if let Some(name) = &self.save {
            eprintln!("Each report was saved in its site's folder as {}", saved_name(name).display());
        }
        eprint!("All sites: {}\n{}", self.found(&total), warnings(&total));
        Ok(status(&total, failed))
    }

    fn found(&self, stats: &Stats) -> String {
        let [high, medium, low] = stats.rated;
        let rated = if self.rate { format!(" ({high} high, {medium} medium, {low} low)") } else { String::new() };
        let files = if stats.files == 1 { "1 file".into() } else { format!("{} files", stats.files) };
        let mut text = match stats.infected {
            0 => format!("nothing found in {files}"),
            1 => format!("1 of {files} needs a look{rated}"),
            n => format!("{n} of {files} need a look{rated}"),
        };
        if stats.not_scanned + stats.incomplete_checks > 0 {
            text += ", and some could not be fully checked";
        }
        text
    }
}

#[cfg(not(unix))]
fn run_quarantine(_: Quarantine) -> Result<u8> {
    Err("quarantine is not available on Windows".into())
}

#[cfg(unix)]
fn run_quarantine(command: Quarantine) -> Result<u8> {
    use malscanit::quarantine::{self, List};

    let full = |path: &Path| platform::full_path(path).map_err(|e| format!("{}: {e}", shown(path)));
    match command {
        Quarantine::List { each, like, web, list: file } => {
            let web = full(&web)?;
            if fs::symlink_metadata(&file).is_ok() {
                return Err(format!("{} exists already", shown(&file)).into());
            }
            let mut list = List::new(&web)?;
            let mut scan: Vec<OsString> = vec!["malscanit".into(), "--site".into()];
            scan.extend(each.then(|| "--each".into()));
            scan.extend(["--".into(), web.into()]);
            let (job, targets) = prepare(Args::parse_from(scan))?;
            let sites = match targets {
                Targets::Together(roots) => roots.into_iter().map(|root| Site { root, skip: HashSet::new() }).collect(),
                Targets::Each(sites) => sites,
            };
            let mut total = Stats::default();
            for (i, Site { root, skip }) in sites.iter().enumerate() {
                eprintln!("Scanning {} of {}: {}", i + 1, sites.len(), shown(root));
                let stats = job.scanner.run_except(std::slice::from_ref(root), skip, |result| {
                    if let Outcome::Scanned { matches, severity: Some(severity), changed, .. } = &result.outcome {
                        list.add(&result.path, matches, *severity, *changed);
                    }
                    Ok(())
                });
                total.add(&stats?);
            }
            for known in &like {
                let found = list.add_like(known)?;
                eprintln!("{found} files are identical to {}", shown(known));
            }
            list.save(&file)?;
            for (path, why) in &list.problems {
                eprintln!("Warning: not listed, check it by hand: {}: {why}", shown(path));
            }
            println!(
                "Will move: {} rated high, {} identical to a file you named.\n\
                 Will stay unless you remove the # in front: {} medium, {} low.",
                list.count("HIGH"),
                list.count("SAME"),
                list.count("MEDIUM"),
                list.count("LOW"),
            );
            if list.replace() > 0 {
                println!("{} are marked REPLACE: if the site uses them, it needs clean copies.", list.replace());
            }
            println!("Nothing has moved yet. Read and edit {}, then use: malscanit quarantine move", shown(&file));
            eprint!("{}", warnings(&total));
            let incomplete = !list.problems.is_empty() || total.not_scanned + total.incomplete_checks > 0;
            Ok(if incomplete { FAILED } else { CLEAN })
        }
        Quarantine::Move { web, list, quarantine } => {
            let web = full(&web)?;
            let running = quarantine::running(&web, &list)?;
            if !running.is_empty() {
                let names = running.into_iter().collect::<Vec<_>>().join(", ");
                eprintln!("Warning: the owner of these files still has programs running here ({names}). If visitors can reach the site, malware can come back.");
            }
            let report = quarantine::store(&web, &list, &quarantine)?;
            let replace: Vec<_> = report.moved.iter().filter(|e| e.replace).collect();
            if !replace.is_empty() {
                println!("If the site uses these, it needs clean copies of them:");
                for entry in replace {
                    println!("  {}", shown(&entry.path));
                }
            }
            Ok(finish(&report, &format!("moved to {}", shown(&quarantine))))
        }
        Quarantine::Undo { web, quarantine, file } => {
            // The name in the web folder may not exist now, so only its start can be made full.
            let (web, given) = (full(&web)?, web);
            let file = file.map(|f| f.strip_prefix(&given).map(Path::to_path_buf).unwrap_or(f));
            Ok(finish(&quarantine::restore(&web, &quarantine, file.as_deref())?, "put back"))
        }
    }
}

#[cfg(unix)]
fn finish(report: &malscanit::quarantine::Report, done: &str) -> u8 {
    for (path, why) in &report.skipped {
        eprintln!("Skipped: {path}: {why}");
    }
    println!("{} files {done}, {} skipped.", report.moved.len(), report.skipped.len());
    if report.skipped.is_empty() { CLEAN } else { FAILED }
}

fn shown(path: &Path) -> String {
    printable(path.as_os_str().as_encoded_bytes())
}

/// Where to save the report of `site` for `--save=name`. A report in a folder of the
/// user's choice says which site it is about; `rest` is what is outside the sites there.
fn save_to(name: &OsString, site: &Path, rest: bool) -> PathBuf {
    if !Path::new(name).is_dir() {
        return saved_name(name);
    }
    let mut file = OsString::from("scan_results-");
    file.push(site.file_name().unwrap_or("site".as_ref()));
    file.push(if rest { "-outside-sites-" } else { "-" });
    file.push(chrono::Local::now().format("%Y%m%d.txt").to_string());
    Path::new(name).join(file)
}

fn saved_name(name: &OsString) -> PathBuf {
    if name.is_empty() {
        return format!("scan_results-{}.txt", chrono::Local::now().format("%Y%m%d")).into();
    }
    name.into()
}

fn warnings(stats: &Stats) -> String {
    let mut text = String::new();
    if stats.not_scanned > 0 {
        text += &format!("Warning: {} paths were not scanned\n", stats.not_scanned);
    }
    if stats.incomplete_checks > 0 {
        text += &format!("Warning: {} checks hit a resource limit and are incomplete\n", stats.incomplete_checks);
    }
    text
}

fn status(stats: &Stats, failed: bool) -> u8 {
    match stats {
        s if s.infected > 0 => INFECTED,
        s if failed || s.not_scanned > 0 || s.incomplete_checks > 0 => FAILED,
        _ => CLEAN,
    }
}

fn main() -> ExitCode {
    // Not a subcommand of `Args`, where it could be a path to scan. For a folder of
    // this name, use `./quarantine`.
    let mut words = std::env::args_os();
    if words.by_ref().nth(1).is_some_and(|word| word == "quarantine") {
        let words = std::iter::once("malscanit quarantine".into()).chain(words);
        return exit(run_quarantine(Quarantine::parse_from(words)));
    }
    let args = Args::parse();
    if args.directory.is_empty() && args.paths.is_empty() {
        let kind = clap::error::ErrorKind::MissingRequiredArgument;
        Args::command().error(kind, "no directory specified").exit();
    }
    exit(run(args))
}

fn exit(result: Result<u8>) -> ExitCode {
    ExitCode::from(result.unwrap_or_else(|e| {
        // The reader closing the pipe (`| head`) is not worth a message.
        let closed = e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
        if !closed {
            eprintln!("Error: {e}");
        }
        FAILED
    }))
}
