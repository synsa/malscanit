//! Text and JSON output.

use std::borrow::Cow;
use std::fmt::Write;

use chrono::{Local, TimeZone};
use serde::Serialize;

use crate::scanner::{FileResult, Match, Outcome};
use crate::severity::{self, Severity};
use crate::whitelist::hex;

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub checksum: bool,
    pub comment: bool,
    pub pattern: bool,
    pub time: bool,
    pub line_number: bool,
    pub hide_ok: bool,
    pub hide_err: bool,
    pub hide_whitelist: bool,
    pub color: bool,
    pub json: bool,
    /// Leave out the `{}` that php-malware-scanner puts around paths.
    pub plain_paths: bool,
    /// One line for each file, with the reasons together.
    pub one_line: bool,
    /// The site these files belong to, for JSON.
    pub site: Option<String>,
    /// Custom format; `None` builds one from the flags above.
    pub format: Option<String>,
}

const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const CYAN: &str = "36";

/// Escapes control and invalid bytes, so a hostile file name cannot forge
/// output lines or send terminal escape sequences.
pub fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let escape = |out: &mut String, bytes: &[u8]| {
        for b in bytes {
            let _ = write!(out, "\\x{b:02x}");
        }
    };
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_control() {
                escape(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                out.push(c);
            }
        }
        escape(&mut out, chunk.invalid());
    }
    out
}

/// Output for one file: zero or more newline-terminated lines.
pub fn render(result: &FileResult, options: &Options) -> String {
    let (state, color, hidden) = match &result.outcome {
        Outcome::Scanned { whitelisted: true, .. } => ("WL", YELLOW, options.hide_whitelist),
        Outcome::Scanned { matches, incomplete_checks: 0, .. } if matches.is_empty() => {
            ("OK", GREEN, options.hide_ok)
        }
        _ => ("ER", RED, options.hide_err),
    };
    if hidden {
        return String::new();
    }
    if options.json {
        return render_json(result, options.site.as_deref());
    }

    let custom = options.format.is_some();
    let paint = |color: &str, s: &str| {
        if options.color && !custom { format!("\x1b[{color}m{s}\x1b[0m") } else { s.to_string() }
    };
    let path = printable(result.path.as_os_str().as_encoded_bytes());
    let (open, close) = if options.plain_paths { ("", "") } else { ("{", "}") };
    let (md5, changed, matches, severity) = match &result.outcome {
        Outcome::NotScanned(why) => {
            let state = if options.color { format!("\x1b[{color}m# ER\x1b[0m") } else { "# ER".into() };
            return format!("{state} # {open}{path}{close} (not scanned: {})\n", printable(why.as_bytes()));
        }
        Outcome::Scanned { md5, changed, matches, severity, .. } => (md5, *changed, matches, *severity),
    };
    let infected = !matches.is_empty();
    let color = match severity {
        Some(Severity::Medium) => YELLOW,
        Some(Severity::Low) => CYAN,
        _ => color,
    };
    if !infected && state == "ER" {
        let state = if options.color { format!("\x1b[{color}m# ER\x1b[0m") } else { "# ER".into() };
        return format!("{state} # {open}{path}{close} (not fully scanned: a check hit a resource limit)\n");
    }

    let format = options.format.clone().unwrap_or_else(|| {
        let mut f = String::from("%S ");
        for (on, part) in [
            (options.time, "%T "),
            (options.checksum, "%M "),
            (true, if options.plain_paths { "# %F" } else { "# {%F}" }), // '#' keeps a line pasted into a shell from running
            (infected && options.pattern, " %P"),
            (infected && options.comment, " %C"),
            (infected && options.line_number, " # %L"),
        ] {
            if on {
                f.push_str(part);
            }
        }
        f
    });

    let line = |m: Option<&Match>| {
        let mut out = String::new();
        let format = match m {
            Some(Match { line: 0, .. }) if !custom => format.strip_suffix(" # %L").unwrap_or(&format),
            _ => &format,
        };
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('S') if custom => out.push_str(state),
                Some('S') => {
                    let state = severity.map_or(state, Severity::name);
                    out.push_str(&paint(color, &format!("# {state}")));
                }
                Some('R') => out.push_str(severity.map_or("", Severity::name)),
                Some('T') => out.push_str(&paint(CYAN, &local_time(changed, "%H:%M %d-%m-%Y"))),
                Some('M') if state == "OK" => out.push_str(&paint(CYAN, &" ".repeat(32))),
                Some('M') => out.push_str(&paint(CYAN, &hex(md5))),
                Some('F') => out.push_str(&path),
                Some('P') => {
                    let pattern = m.map_or(String::new(), |m| printable(&m.pattern));
                    let mark = if custom { "" } else { "#" };
                    out.push_str(&paint(color, &format!("{mark}{pattern}")));
                }
                Some('C') => out.push_str(&paint(CYAN, &m.map_or(String::new(), |m| printable(&m.comment)))),
                Some('L') => out.push_str(&m.map_or(0, |m| m.line).to_string()),
                Some(other) => out.extend(['%', other]),
                None => out.push('%'),
            }
        }
        out.push('\n');
        out
    };
    if infected && options.one_line {
        let all = Match { comment: severity::summary(matches), ..matches[0].clone() };
        return line(Some(&all));
    }
    if infected { matches.iter().map(|m| line(Some(m))).collect() } else { line(None) }
}

pub fn local_time(seconds: i64, format: &str) -> String {
    Local.timestamp_opt(seconds, 0).single().map_or_else(|| "?".into(), |t| t.format(format).to_string())
}

fn render_json(result: &FileResult, site: Option<&str>) -> String {
    #[derive(Serialize)]
    struct JsonMatch<'a> {
        pattern: Cow<'a, str>,
        comment: Cow<'a, str>,
        line: Option<usize>,
    }
    #[derive(Serialize)]
    #[serde(tag = "status", rename_all = "snake_case")]
    enum JsonOutcome<'a> {
        Ok { md5: String, changed: i64 },
        Incomplete { md5: String, changed: i64, incomplete_checks: usize },
        Infected {
            md5: String,
            changed: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            severity: Option<Severity>,
            matches: Vec<JsonMatch<'a>>,
            incomplete_checks: usize,
        },
        Whitelisted { md5: String, changed: i64 },
        NotScanned { error: &'a str },
    }
    #[derive(Serialize)]
    struct JsonFile<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        site: Option<&'a str>,
        path: Cow<'a, str>,
        #[serde(flatten)]
        outcome: JsonOutcome<'a>,
    }

    let outcome = match &result.outcome {
        Outcome::NotScanned(error) => JsonOutcome::NotScanned { error },
        Outcome::Scanned { md5, changed, whitelisted, matches, severity, incomplete_checks } => {
            let (md5, changed, incomplete_checks) = (hex(md5), *changed, *incomplete_checks);
            if *whitelisted {
                JsonOutcome::Whitelisted { md5, changed }
            } else if matches.is_empty() {
                match incomplete_checks {
                    0 => JsonOutcome::Ok { md5, changed },
                    _ => JsonOutcome::Incomplete { md5, changed, incomplete_checks },
                }
            } else {
                let matches = matches
                    .iter()
                    .map(|m| JsonMatch {
                        pattern: String::from_utf8_lossy(&m.pattern),
                        comment: String::from_utf8_lossy(&m.comment),
                        line: (m.line > 0).then_some(m.line),
                    })
                    .collect();
                JsonOutcome::Infected { md5, changed, severity: *severity, matches, incomplete_checks }
            }
        }
    };
    let file = JsonFile { site, path: String::from_utf8_lossy(result.path.as_os_str().as_encoded_bytes()), outcome };
    serde_json::to_string(&file).expect("plain data always serializes") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::severity::Sign;

    fn infected() -> FileResult {
        FileResult {
            path: "b\n\x1b[2J".into(),
            outcome: Outcome::Scanned {
                md5: [0xab; 16],
                changed: 0,
                whitelisted: false,
                matches: vec![Match { pattern: b"x\xff".to_vec(), comment: b"# c".to_vec(), line: 2, sign: Sign::Weak }],
                severity: None,
                incomplete_checks: 0,
            },
        }
    }

    #[test]
    fn text() {
        let mut o = Options { pattern: true, line_number: true, ..Default::default() };
        assert_eq!(render(&infected(), &o), "# ER # {b\\x0a\\x1b[2J} #x\\xff # 2\n");
        o.plain_paths = true;
        assert_eq!(render(&infected(), &o), "# ER # b\\x0a\\x1b[2J #x\\xff # 2\n");
        o.format = Some("%S|%F|%L|%%|%z|%".into());
        assert_eq!(render(&infected(), &o), "ER|b\\x0a\\x1b[2J|2|%%|%z|%\n");
        o.hide_err = true;
        assert_eq!(render(&infected(), &o), "");
    }

    #[test]
    fn json_is_one_valid_line() {
        let text = render(&infected(), &Options { json: true, ..Default::default() });
        assert_eq!(text.matches('\n').count(), 1);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["path"], "b\n\x1b[2J");
        assert_eq!(value["status"], "infected");
        assert_eq!(value["matches"][0]["line"], 2);
    }

    #[test]
    fn printable_escapes_c1_controls() {
        assert_eq!(printable("é\u{9b}".as_bytes()), "é\\xc2\\x9b");
    }
}
