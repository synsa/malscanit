//! Support for `--site`: what to scan on a customer's website.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Files that PHP or the web server may run or obey, and icons, which malware
/// often uses to hide code.
pub const EXTENSIONS: [&str; 13] = [
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phar", ".inc", ".ico", ".htaccess", ".ini",
];

/// How far below a starting folder to look for WordPress.
const MAX_DEPTH: usize = 4;
/// Each version costs a download, so a hostile site must not choose how many.
const MAX_VERSIONS: usize = 10;

/// Versions of the WordPress installs in or below `roots`.
pub fn wordpress_versions(roots: &[PathBuf]) -> BTreeSet<String> {
    let mut versions = BTreeSet::new();
    let mut stack: Vec<_> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        if versions.len() == MAX_VERSIONS {
            break;
        }
        versions.extend(installed_version(&dir.join("wp-includes/version.php")));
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
    versions
}

fn installed_version(file: &Path) -> Option<String> {
    if !fs::symlink_metadata(file).ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    File::open(file).ok()?.take(64 << 10).read_to_end(&mut text).ok()?;
    parse_version(&String::from_utf8_lossy(&text))
}

/// Reads `$wp_version = '6.4.1';`. Betas are skipped: they have no checksums.
fn parse_version(php: &str) -> Option<String> {
    php.lines().find_map(|line| {
        let value = line.trim().strip_prefix("$wp_version")?.trim_start().strip_prefix('=')?.trim();
        let value = value.strip_suffix(';')?.trim_end();
        let version = value.strip_prefix('\'')?.strip_suffix('\'')?;
        crate::whitelist::is_wordpress_version(version).then(|| version.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("<?php\n$wp_version = '6.4.1';\n"), Some("6.4.1".into()));
        assert_eq!(parse_version("$wp_version='7.2';"), Some("7.2".into()));
        for bad in ["$wp_version = '7.3-beta1';", "$wp_version = '6.4&x=../';", "$wp_version = ", "$wp_db_version = 5;", ""] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn finds_installs_in_subfolders() {
        let dir = tempfile::tempdir().unwrap();
        for (path, version) in [("", "7.2"), ("a/blog", "6.4.1"), ("1/2/3/4/5", "5.0")] {
            let includes = dir.path().join(path).join("wp-includes");
            fs::create_dir_all(&includes).unwrap();
            fs::write(includes.join("version.php"), format!("<?php\n$wp_version = '{version}';\n")).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), dir.path().join("a/loop")).unwrap();
        let found = wordpress_versions(&[dir.path().to_path_buf()]);
        assert_eq!(found.into_iter().collect::<Vec<_>>(), ["6.4.1", "7.2"]); // 5.0 is too deep
    }
}
