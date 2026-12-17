use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};

use malscanit::report::{self, local_time, printable, render};
use malscanit::scanner::{self, Outcome, Scanner};
use malscanit::whitelist::{self, Whitelist};
use malscanit::{Result, platform, rules, site};

const CLEAN: u8 = 0;
const INFECTED: u8 = 1;
const FAILED: u8 = 2;

/// Scan websites for PHP malware and web shells.
#[derive(Parser)]
#[command(version = env!("MALSCANIT_VERSION"), after_help = "Exit status: 0 clean, 1 malware found, 2 error or incomplete scan")]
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
    /// replacing an earlier one from the same day.
    #[arg(long, value_name = "FILE", num_args = 0..=1, require_equals = true, default_missing_value = "", help_heading = "Output")]
    save: Option<OsString>,
    /// Never use color
    #[arg(short, long, help_heading = "Output")]
    no_color: bool,
    /// No statistics
    #[arg(long, help_heading = "Output")]
    disable_stats: bool,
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
    fn create(name: &OsString) -> Result<(Self, File)> {
        let mut path = PathBuf::from(name);
        if path.as_os_str().is_empty() {
            path = format!("scan_results-{}.txt", chrono::Local::now().format("%Y%m%d")).into();
        }
        let describe = |e: io::Error| format!("cannot save to {}: {e}", path.display());
        if path.is_dir() {
            return Err(format!("cannot save to {}: it is a folder", path.display()).into());
        }
        let mut temporary = path.clone().into_os_string();
        temporary.push(format!(".{}.tmp", std::process::id()));
        // Fails if the name is taken, even by a link.
        let file = File::options().write(true).create_new(true).open(&temporary).map_err(describe)?;
        Ok((Self { path, temporary: temporary.into() }, file))
    }

    fn finish(self) -> Result<()> {
        fs::rename(&self.temporary, &self.path).map_err(|e| format!("cannot save to {}: {e}", self.path.display()))?;
        eprintln!("Results saved to {}", self.path.display());
        Ok(())
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary); // already gone if it was renamed
    }
}

fn run(args: Args) -> Result<u8> {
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
        format: args.output_format,
    };

    let scanner = Scanner::new(options, whitelist)?.with_releases(releases);
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let (started, clock) = (now(), Instant::now());
    let (saved, file) = args.save.as_ref().map(Saved::create).transpose()?.unzip();
    let mut out: BufWriter<Box<dyn Write>> = BufWriter::new(match file {
        Some(file) => Box::new(file),
        None => Box::new(io::stdout().lock()),
    });
    let mut rated = Vec::new();
    let stats = scanner.run(&roots, |result| {
        let text = render(&result, &output);
        if rate && !args.json {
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
        if terminal {
            out.flush()?;
        }
        Ok(())
    })?;
    rated.sort_by_key(|(severity, _)| std::cmp::Reverse(*severity)); // equal ones stay in order
    for (_, text) in rated {
        out.write_all(text.as_bytes())?;
    }
    let [high, medium, low] = stats.rated;

    if !args.disable_stats {
        let stamp = |t| local_time(t, "%Y-%m-%d %H:%M:%S");
        let bases: Vec<_> = roots.iter().map(|p| printable(p.as_os_str().as_encoded_bytes())).collect();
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
        if rate {
            text += &format!("Rated high: {high}, medium: {medium}, low: {low}\n");
        }
        if stats.whitelisted > 0 {
            text += &format!("Total whitelisted: {}\n", stats.whitelisted);
        }
        if args.json { eprint!("{text}") } else { out.write_all(text.as_bytes())? }
    }
    let mut warnings = String::new();
    if stats.not_scanned > 0 {
        warnings += &format!("Warning: {} paths were not scanned\n", stats.not_scanned);
    }
    if stats.incomplete_checks > 0 {
        warnings += &format!("Warning: {} checks hit a resource limit and are incomplete\n", stats.incomplete_checks);
    }
    eprint!("{warnings}");
    if saved.is_some() && !args.json {
        out.write_all(warnings.as_bytes())?;
    }
    out.flush()?;
    drop(out); // Windows cannot rename an open file
    if let Some(saved) = saved {
        if !args.json {
            let rated = if rate { format!(": {high} high, {medium} medium, {low} low") } else { String::new() };
            eprintln!("{} of {} files need a look{rated}", stats.infected, stats.files);
        }
        saved.finish()?;
    }
    Ok(match stats {
        s if s.infected > 0 => INFECTED,
        s if s.not_scanned > 0 || s.incomplete_checks > 0 => FAILED,
        _ => CLEAN,
    })
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.directory.is_empty() && args.paths.is_empty() {
        let kind = clap::error::ErrorKind::MissingRequiredArgument;
        Args::command().error(kind, "no directory specified").exit();
    }
    ExitCode::from(run(args).unwrap_or_else(|e| {
        // The reader closing the pipe (`| head`) is not worth a message.
        let closed = e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
        if !closed {
            eprintln!("Error: {e}");
        }
        FAILED
    }))
}
