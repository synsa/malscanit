//! Where a file is, as evidence. PHP in a folder for uploads or pictures is seldom
//! there for a good reason, but some sites do keep scripts beside their pictures.
//! So most places only make other weak signs count. Nothing here depends on which
//! software the site uses.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::php_structure::{Kind, Lexer, MAX_TOKENS, Token, find_suspicious};
use crate::report::printable;
use crate::severity::Sign;

/// Folders for files that visitors or owners upload.
const UPLOADS: &[&str] = &["uploads"];

/// Folders for things that are not code. Compared exactly: `Image` and `Font` are
/// what programmers call folders of classes.
const NOT_FOR_CODE: &[&str] = &[
    "audio", "cert", "certs", "css", "emoji", "favicon", "flash", "font", "fonts", "gallery", "galleries", "icon",
    "icons", "image", "images", "img", "imgs", "js", "logs", "media", "photo", "photos", "pics", "pictures", "smilies",
    "sounds", "stylesheets", "svg", "temp", "thumbnails", "thumbs", "tmp", "upload", "userfiles", "video", "videos",
    "webfonts",
];

/// Hidden folders that programmers and their tools make, which can hold code.
const TOOLS: &[&str] = &[
    ".build", ".config", ".ddev", ".dep", ".devcontainer", ".docker", ".git", ".github", ".gitlab", ".helpers", ".husky", ".idea",
    ".phan", ".phpstorm.meta.php", ".pnpm", ".psysh", ".svn", ".vscode", ".yarn",
];

/// A hidden folder with more PHP files than this, and little else, is likely a copy
/// of a whole site or project.
const MAX_HIDDEN: usize = 20;

/// Pictures, fonts, sound, video and documents: nothing that can hold code.
pub const MEDIA: &[&str] = &[
    ".avif", ".bmp", ".eot", ".gif", ".jpeg", ".jpg", ".mp3", ".mp4", ".otf", ".pdf", ".png", ".svg", ".tif", ".tiff",
    ".ttf", ".webm", ".webp", ".woff", ".woff2",
];

/// Styles and scripts for the browser. Old sites do make them with PHP, so only
/// what that PHP does counts.
pub const STYLES: &[&str] = &[".css", ".js"];

const ASSETS: &[&str] = &[".css", ".js", ".less", ".map", ".scss"];

const PHP: &[&str] = &[".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".phar", ".inc"];

/// Only this much is read at each end of a picture, so that a site with many
/// photos does not take long.
pub const MEDIA_BYTES: u64 = 64 << 10;

/// Functions that malware needs, and scripts that make a picture or stylesheet do not.
const UNUSUAL: &[&str] = &[
    "assert", "base64_decode", "convert_uudecode", "create_function", "exec", "fsockopen", "gzdecode", "gzinflate",
    "gzuncompress", "hex2bin", "mail", "move_uploaded_file", "passthru", "pcntl_exec", "popen", "proc_open",
    "shell_exec", "str_rot13", "system",
];

pub fn has_extension(name: &[u8], list: &[&str]) -> bool {
    let dot = name.iter().rposition(|&b| b == b'.');
    dot.is_some_and(|dot| list.iter().any(|e| name[dot..].eq_ignore_ascii_case(e.as_bytes())))
}

#[derive(Debug, Clone, Copy, Default)]
struct Count {
    php: usize,
    /// Pictures, fonts, styles and scripts for the browser.
    assets: usize,
    others: usize,
    /// Home pages, such as `index.php`.
    home: usize,
}

/// How many files of each kind are in the folders of a site.
#[derive(Debug, Default)]
pub struct Folders {
    root: PathBuf,
    /// For each folder: its own files, and those in it and below.
    counts: HashMap<PathBuf, (Count, Count)>,
}

impl Folders {
    pub fn new(root: &Path) -> Self {
        Self { root: root.into(), counts: HashMap::new() }
    }

    /// Counts the files called `names` in `folder`.
    pub fn add<'a>(&mut self, folder: &Path, names: impl Iterator<Item = &'a [u8]>) {
        let mut own = Count::default();
        for name in names {
            if has_extension(name, PHP) {
                own.php += 1;
                own.home += usize::from(name.to_ascii_lowercase().starts_with(b"index."));
            } else if has_extension(name, MEDIA) || has_extension(name, ASSETS) {
                own.assets += 1;
            } else {
                own.others += 1;
            }
        }
        for above in folder.ancestors().take_while(|a| *a != self.root) {
            let (_, all) = self.counts.entry(above.into()).or_default();
            all.php += own.php;
            all.assets += own.assets;
            all.others += own.others;
        }
        self.counts.entry(folder.into()).or_default().0 = own;
    }

    /// What `folder` says about a file in it. Call it when every folder is counted.
    pub fn place(&self, folder: &Path) -> Place {
        let above = || folder.ancestors().take_while(|a| *a != self.root && a.starts_with(&self.root));
        let named = |path: &Path, list: &'static [&'static str]| {
            list.iter().find(|n| path.file_name() == Some(OsStr::new(n))).copied()
        };
        if let Some(name) = above().find_map(|a| named(a, UPLOADS)) {
            return Place { unwanted: true, why: format!("in a folder for uploaded files ({name})") };
        }
        let hidden = above().find_map(|a| {
            let name = a.file_name()?.to_str()?;
            let all = self.counts.get(a)?.1;
            let few = all.php <= MAX_HIDDEN || all.php <= all.assets + all.others;
            (name.starts_with('.') && few && !TOOLS.contains(&name)).then_some(name)
        });
        if let Some(name) = hidden {
            return Place { unwanted: true, why: format!("in a hidden folder ({})", printable(name.as_bytes())) };
        }
        // A folder that is mostly code is for code, whatever its name.
        let name = above().find_map(|a| {
            let all = self.counts.get(a)?.1;
            named(a, NOT_FOR_CODE).filter(|_| all.php <= all.assets + all.others)
        });
        if let Some(name) = name {
            return Place { unwanted: false, why: format!("in a folder that is not meant for code ({name})") };
        }
        // A home page and its pictures are often in one folder.
        let own = self.counts.get(folder).map(|c| c.0).unwrap_or_default();
        let lone = folder != self.root && own.php == 1 && own.home == 0 && own.assets >= 3;
        let why = if lone { "the only PHP file among pictures or styles" } else { "" };
        Place { unwanted: false, why: why.into() }
    }
}

/// What is known about the folder that a file is in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    /// Code hardly ever belongs here, so it is reported by itself.
    unwanted: bool,
    /// Says why code is unexpected here; empty if it is not.
    why: String,
}

impl Place {
    /// How much the place adds to a file's rating.
    pub fn points(&self) -> usize {
        match self.why() {
            Some(_) if self.unwanted => 2,
            Some(_) => 1,
            None => 0,
        }
    }

    /// Why code is unexpected here, if it is.
    pub fn why(&self) -> Option<&str> {
        Some(&*self.why).filter(|why| !why.is_empty())
    }

    /// Finds something to report about the file called `name` because of where it is.
    pub fn check(&self, name: &[u8], php: &[u8]) -> Option<Found> {
        if has_extension(name, STYLES) {
            let (offset, what) = unusual(php)?;
            let detail = format!("{what}, in a file that should only hold styles or scripts for the browser");
            return Some(Found { kind: "code", sign: Sign::Medium, detail, offset });
        }
        let why = self.why().filter(|_| has_extension(name, PHP))?;
        if let Some((offset, what)) = unusual(php) {
            return Some(Found { kind: "code", sign: Sign::Medium, detail: format!("{what}, {why}"), offset });
        }
        if self.unwanted && does_something(php) {
            let detail = format!("PHP code {why}. Some software does this, but so do many break-ins");
            return Some(Found { kind: "unwanted", sign: Sign::Place, detail, offset: 0 });
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub kind: &'static str,
    pub sign: Sign,
    pub detail: String,
    pub offset: usize,
}

fn symbol(tokens: &[Token], i: usize, text: &[u8]) -> bool {
    tokens.get(i).is_some_and(|t| t.kind == Kind::Symbol && t.text == text)
}

fn is_method(tokens: &[Token], i: usize) -> bool {
    i > 0
        && (["->", "?->", "::"].iter().any(|s| symbol(tokens, i - 1, s.as_bytes()))
            || (tokens[i - 1].kind == Kind::Name
                && ["function", "new"].iter().any(|w| tokens[i - 1].text.eq_ignore_ascii_case(w.as_bytes()))))
}

/// Code that is ordinary in a program, but not beside pictures.
fn unusual(php: &[u8]) -> Option<(usize, String)> {
    if let Some(hit) = find_suspicious(php).0.first() {
        return Some((hit.offset, "Runs text as code, or hides which function it calls".into()));
    }
    let tokens = Lexer::tokenize(php);
    for (i, token) in tokens.iter().enumerate() {
        if token.kind == Kind::Template && php.get(token.offset) == Some(&b'`') {
            return Some((token.offset, "Runs a shell command".into()));
        }
        if token.kind != Kind::Name || !symbol(&tokens, i + 1, b"(") || is_method(&tokens, i) {
            continue;
        }
        let name = token.text.strip_prefix(b"\\").unwrap_or(token.text);
        if let Some(name) = UNUSUAL.iter().find(|n| name.eq_ignore_ascii_case(n.as_bytes())) {
            return Some((token.offset, format!("Uses {name}()")));
        }
    }
    None
}

/// False for files with no code that could do harm: empty ones, lists of settings,
/// pages that only redirect, and data behind an `exit`.
fn does_something(php: &[u8]) -> bool {
    const HARMLESS: &[&str] = &[
        "array", "declare", "define", "defined", "die", "dirname", "empty", "exit", "header", "http_response_code", "if",
        "isset", "list",
    ];
    let tokens = Lexer::tokenize(php);
    let word = |i: usize, list: &[&str]| {
        tokens.get(i).is_some_and(|t| t.kind == Kind::Name && list.iter().any(|w| t.text.eq_ignore_ascii_case(w.as_bytes())))
    };
    if word(0, &["exit", "die"]) {
        return false;
    }
    tokens.len() == MAX_TOKENS
        || (0..tokens.len()).any(|i| {
            let called = symbol(&tokens, i + 1, b"(");
            match tokens[i].kind {
                Kind::Name if called => !word(i, HARMLESS),
                Kind::Name => word(i, &["include", "include_once", "require", "require_once", "eval"]),
                Kind::Variable => called,
                Kind::Template => php.get(tokens[i].offset) == Some(&b'`'),
                _ => false,
            }
        })
}

/// Offset of PHP code in a picture or other file that cannot hold any.
pub fn code_in_media(content: &[u8]) -> Option<usize> {
    content.windows(6).position(|w| w[..5].eq_ignore_ascii_case(b"<?php") && w[5].is_ascii_whitespace())
}

fn starts_with(content: &[u8], text: &[u8]) -> bool {
    content.get(..text.len()).is_some_and(|start| start.eq_ignore_ascii_case(text))
}

fn without_space(content: &[u8]) -> &[u8] {
    content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(content).trim_ascii_start()
}

/// Whether a file starts as PHP does. Scripts that show code mention `<?php` too, but later.
pub fn is_php(content: &[u8]) -> bool {
    let content = without_space(content);
    starts_with(content, b"<?") && !starts_with(content, b"<?xml")
}

/// Whether a file starts as Apache's settings do. Break-ins keep copies of theirs
/// under other names, to put them back when someone deletes them.
pub fn is_server_config(content: &[u8]) -> bool {
    let content = without_space(content);
    [&b"<IfModule"[..], b"<FilesMatch", b"RewriteEngine"].iter().any(|s| starts_with(content, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(folder: &str, names: &[&str], code: &str) -> Option<&'static str> {
        let mut folders = Folders::new(Path::new("/images/site"));
        let folder = Path::new("/images/site").join(folder);
        folders.add(&folder, names.iter().map(|n| n.as_bytes()));
        folders.place(&folder).check(b"x.php", format!("<?php {code}").as_bytes()).map(|f| f.kind)
    }

    #[test]
    fn places_count_as_evidence() {
        let pictures = &["a.jpg", "b.PNG", "c.gif", "x.php"][..];
        let code = &["a.php", "b.jpg", "x.php"][..];
        for (folder, names, php, want) in [
            ("uploads/2024/05", code, "$x = file_get_contents('a');", Some("unwanted")),
            ("uploads", code, "include 'a.ico';", Some("unwanted")),
            ("uploads", code, "eval($x);", Some("code")),
            ("shop/images/new", pictures, "mail($a, $b, $c);", Some("code")),
            ("css", pictures, "echo `ls`;", Some("code")),
            ("team", pictures, "$f($x);", Some("code")),
            (".fonts", code, "readfile('a');", Some("unwanted")),
            ("a/.sess/b", code, "eval($x);", Some("code")),
            // Harmless, or nothing to go on.
            (".github/scripts", code, "eval($x);", None),
            (".cache", code, "return array('a' => 1);", None),
            ("uploads", code, "", None),
            ("uploads", code, "exit(0); ?> {\"a\": \"b(c)\"}", None),
            ("uploads", code, "return array('a' => 1);", None),
            ("uploads", code, "header('Location: ../'); exit;", None),
            ("images", pictures, "$i = imagecreatefromjpeg($f); imagejpeg($i);", None),
            ("images", pictures, "$this->mail($a); function mail($a) {}", None),
            ("images", code, "mail($a, $b, $c);", None),
            ("lib/Image", code, "echo base64_decode($x);", None),
            ("blog", &["a.jpg", "b.jpg", "c.jpg", "index.php"], "mail($a, $b, $c);", None),
            ("", pictures, "mail($a, $b, $c);", None),
            ("team", &["a.jpg", "b.jpg", "c.jpg", "x.php", "y.php"], "mail($a, $b, $c);", None),
        ] {
            assert_eq!(kind(folder, names, php), want, "{folder}: {php}");
        }
    }

    #[test]
    fn folders_below_count() {
        let root = Path::new("/site");
        let mut folders = Folders::new(root);
        folders.add(root, [].into_iter());
        folders.add(&root.join("img"), [&b"a.png"[..], b"b.png"].into_iter());
        folders.add(&root.join("img/wp"), [&b"x.php"[..]].into_iter());
        folders.add(&root.join("tmp/copy/src"), [&b"x.php"[..], b"y.php", b"z.md"].into_iter());
        assert!(folders.place(&root.join("img/wp")).why().is_some());
        assert_eq!(folders.place(&root.join("tmp/copy/src")).why(), None);
        assert_eq!(folders.place(root).why(), None);
    }

    #[test]
    fn knows_files_by_their_start() {
        assert!(is_php(b"\xef\xbb\xbf\n<?php echo 1;") && is_php(b"<? $a;"));
        assert!(!is_php(b"<?xml version='1.0'?>") && !is_php(b"var a = '<?php';") && !is_php(b""));
        assert!(is_server_config(b" <ifmodule mod_rewrite.c>") && !is_server_config(b"a { b: c }"));
    }

    #[test]
    fn finds_code_in_pictures() {
        assert_eq!(code_in_media(b"GIF89a\0<?php echo 1;"), Some(7));
        assert_eq!(code_in_media(b"\xff\xd8<?PHP\necho 1;"), Some(2));
        assert_eq!(code_in_media(b"<?xpacket begin?><?phpx <?= <?php"), None);
    }
}
