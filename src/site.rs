//! Support for `--site`: what to scan on a customer's website.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::official::Release;
use crate::platform;
use crate::report::printable;
use crate::whitelist::{self, Md5};

/// Files that PHP or the web server may run or obey, and icons, which malware
/// often uses to hide code.
pub const EXTENSIONS: [&str; 13] = [
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phar", ".inc", ".ico", ".htaccess", ".ini",
];

/// How far below a starting folder to look for WordPress.
const MAX_DEPTH: usize = 4;
/// Each release costs a download, so a hostile site must not choose how many.
const MAX_DOWNLOADS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
struct WordPress {
    root: PathBuf,
    /// `None` if it is not a released version, or could not be read.
    version: Option<String>,
    locale: String,
}

/// Finds software in or below `roots` whose official files can be compared, and
/// downloads their checksums. Says on stderr what it found and what it cannot check.
pub fn releases(roots: &[PathBuf]) -> Vec<Release> {
    let mut downloads: HashMap<(String, String), Option<HashMap<String, Md5>>> = HashMap::new();
    let mut releases = Vec::new();
    for WordPress { root, version, locale } in find_wordpress(roots) {
        let place = printable(root.as_os_str().as_encoded_bytes());
        let Some(version) = version else {
            eprintln!("Warning: cannot tell which WordPress version is in {place}, so its files were not compared with the official ones.");
            continue;
        };
        let key = (version.clone(), locale.clone());
        if !downloads.contains_key(&key) && downloads.len() == MAX_DOWNLOADS {
            eprintln!("Warning: too many WordPress versions, so {place} was not compared with the official files.");
            continue;
        }
        let files = downloads.entry(key).or_insert_with(|| {
            let files = whitelist::wordpress_files(&version, &locale);
            files.inspect_err(|e| eprintln!("Warning: WordPress {version} ({locale}): {e}.")).ok()
        });
        match files {
            Some(files) => {
                eprintln!("WordPress {version} in {place}: comparing with the official files");
                releases.push(Release {
                    name: format!("WordPress {version}"),
                    root,
                    files: files.clone(),
                    closed: &["wp-admin/", "wp-includes/"],
                    open: &["wp-content/"],
                });
            }
            None => eprintln!("Warning: {place} was not compared with the official files. Expect more false alarms."),
        }
    }
    releases
}

fn find_wordpress(roots: &[PathBuf]) -> Vec<WordPress> {
    let mut found = Vec::new();
    let mut stack: Vec<_> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        found.extend(wordpress_in(&dir));
        if depth == MAX_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            // file_type() does not follow symlinks.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    found.sort_unstable_by(|a, b| a.root.cmp(&b.root));
    found.dedup();
    found
}

fn wordpress_in(root: &Path) -> Option<WordPress> {
    let file = root.join("wp-includes/version.php");
    if !fs::symlink_metadata(&file).ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    // If it cannot be read, the version is unknown, and the caller says so.
    let _ = platform::open(&file, false).and_then(|f| f.take(64 << 10).read_to_end(&mut text));
    let text = String::from_utf8_lossy(&text);
    let version = assigned(&text, "$wp_version").filter(|v| whitelist::is_wordpress_version(v));
    let locale = assigned(&text, "$wp_local_package").filter(|l| whitelist::is_locale(l));
    Some(WordPress {
        root: root.into(),
        version: version.map(String::from),
        locale: locale.unwrap_or("en_US").into(),
    })
}

/// Reads `6.4.1` from `$name = '6.4.1';`.
fn assigned<'a>(php: &'a str, name: &str) -> Option<&'a str> {
    php.lines().find_map(|line| {
        let value = line.trim().strip_prefix(name)?.trim_start().strip_prefix('=')?.trim();
        value.strip_suffix(';')?.trim_end().strip_prefix('\'')?.strip_suffix('\'')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_installs_in_subfolders() {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in [
            ("", "$wp_version = '7.2';"),
            ("a/blog", "$wp_version='6.4.1';\n$wp_local_package = 'fr_FR';"),
            ("beta", "$wp_version = '7.3-beta1';"),
            ("evil", "$wp_version = '6.4&x=../';\n$wp_local_package = '&x';"),
            ("none", "$wp_db_version = 5;"),
            ("1/2/3/4/5", "$wp_version = '5.0';"), // too deep
        ] {
            let includes = dir.path().join(path).join("wp-includes");
            fs::create_dir_all(&includes).unwrap();
            fs::write(includes.join("version.php"), format!("<?php\n{text}\n")).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), dir.path().join("a/loop")).unwrap();
        let found = find_wordpress(&[dir.path().to_path_buf()]);
        let found: Vec<_> = found.iter().map(|w| (w.version.as_deref(), &*w.locale)).collect();
        let unknown = (None, "en_US");
        assert_eq!(found, [(Some("7.2"), "en_US"), (Some("6.4.1"), "fr_FR"), unknown, unknown, unknown]);
    }
}
