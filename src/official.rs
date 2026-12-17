//! Compares installed software with the files its makers published. This finds
//! malware that no signature knows about. It does not depend on which software
//! it is: `site.rs` finds installs and says where their checksums come from.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::platform;
use crate::scanner::Match;
use crate::severity::Sign;
use crate::whitelist::{Md5, md5};

/// Types that run as PHP, plus icons, which malware uses to hide PHP. Hosts and
/// security plugins often add .htaccess and .ini files, so those are left out.
const CODE: [&str; 11] =
    [".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phar", ".inc", ".ico"];

/// One install, and the files its release should have.
#[derive(Debug, Clone)]
pub struct Release {
    /// Such as "WordPress 6.4.1".
    pub name: String,
    pub root: PathBuf,
    /// Keyed by path below `root`, with `/` separators.
    pub files: HashMap<String, Md5>,
    /// Folders, ending in `/`, that should hold nothing but the release's files.
    pub closed: &'static [&'static str],
    /// Folders, ending in `/`, whose files the owner may update separately.
    pub open: &'static [&'static str],
}

impl Release {
    /// Says what is wrong with a file, if it belongs to this install.
    pub fn check(&self, path: &Path, content: &[u8]) -> Option<Match> {
        let below = path.strip_prefix(&self.root).ok()?;
        let below = platform::with_slashes(below.as_os_str().as_encoded_bytes());
        let below = String::from_utf8_lossy(&below);
        let in_any = |folders: &[&str]| folders.iter().any(|f| below.starts_with(f));
        let (kind, comment) = match self.files.get(&*below) {
            _ if in_any(self.open) => return None,
            Some(want) if *want == md5(content) => return None,
            Some(_) => ("changed", format!("# Differs from the official {} file", self.name)),
            None if in_any(self.closed) && is_code(&below) => {
                ("extra", format!("# Not part of {}, but in a folder only for its files", self.name))
            }
            None => return None,
        };
        Some(Match { pattern: format!("[official:{kind}]").into(), comment: comment.into(), line: 0, sign: Sign::Official })
    }
}

fn is_code(path: &str) -> bool {
    path.rfind('.').is_some_and(|dot| CODE.iter().any(|e| path[dot..].eq_ignore_ascii_case(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_changed_and_extra_files() {
        let files = ["index.php", "inc/a.php", "themes/t.php"].map(|f| (f.to_string(), md5(b"good")));
        let release = Release {
            name: "Thing 1.0".into(),
            root: "/site".into(),
            files: files.into(),
            closed: &["inc/"],
            open: &["themes/"],
        };
        for (path, content, want) in [
            ("/site/index.php", "good", None),
            ("/site/index.php", "bad", Some("[official:changed]")),
            ("/site/inc/a.php", "bad", Some("[official:changed]")),
            ("/site/inc/b.PHP", "good", Some("[official:extra]")),
            ("/site/inc/sub/x.ico", "", Some("[official:extra]")),
            ("/site/inc/.htaccess", "", None),
            ("/site/inc.php", "", None),
            ("/site/mine.php", "", None),
            ("/site/themes/t.php", "bad", None),
            ("/other/index.php", "bad", None),
        ] {
            let found = release.check(Path::new(path), content.as_bytes());
            assert_eq!(found.map(|m| m.pattern), want.map(|w| w.as_bytes().to_vec()), "{path}");
        }
    }
}
