//! End-to-end checks of the built binary.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const SHELL: &str = "<?php @eval($_POST['x']);\n";

fn malscanit(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_malscanit")).current_dir(dir).args(args).output().unwrap()
}

fn site() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir_all(p.join("bad/cache")).unwrap();
    fs::create_dir(p.join("good")).unwrap();
    fs::write(p.join("good/a.php"), "<?php echo 1;\n").unwrap();
    fs::write(p.join("good/b.txt"), SHELL).unwrap();
    fs::write(p.join("bad/cache/b.PHP"), SHELL).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("..", p.join("good/loop")).unwrap();
    dir
}

#[test]
fn exit_status() {
    let dir = site();
    for (args, want) in [
        (&["-d", "good"][..], 0),
        (&["-d", "bad"], 1),
        (&["-d", "bad", "-i", "/cache"], 0),
        (&["-d", "good", "-e", "txt"], 1),
        (&["-E", "good"], 1),
        (&["good/b.txt"], 1),
        (&["-d", "{good,bad}"], 1),
        (&["-d", "{go*,nope}"], 0),
        (&["--base64", "good"], 0),
        (&["-kpL", "bad"], 1),
        (&["-d", "nope"], 2),
        (&[], 2),
        (&["--nope"], 2),
        (&["--jobs", "0", "good"], 2),
        (&["--rules-dir", "good", "good"], 2),
    ] {
        let out = malscanit(dir.path(), args);
        assert_eq!(out.status.code(), Some(want), "{args:?}: {out:?}");
    }
}

#[test]
fn version_names_the_commit() {
    let text = String::from_utf8(malscanit(Path::new("."), &["--version"]).stdout).unwrap();
    assert!(text.starts_with(concat!("malscanit ", env!("CARGO_PKG_VERSION"), " (")), "{text}");
}

#[test]
fn output() {
    let dir = site();
    let text = |args: &[&str]| String::from_utf8(malscanit(dir.path(), args).stdout).unwrap();
    assert_eq!(text(&["-k", "--disable-stats", "good"]), "");
    assert_eq!(text(&["--disable-stats", "-o", "%S %L", "bad"]), "ER 1\n");
    assert!(text(&["good"]).contains("Total files scanned: 1\n"));
    let json: serde_json::Value = serde_json::from_str(&text(&["--json", "bad"])).unwrap();
    assert_eq!(json["status"], "infected");
}

#[test]
fn unscannable_files_make_the_scan_incomplete() {
    let dir = site();
    let big = fs::File::create(dir.path().join("good/big.php")).unwrap();
    big.set_len(2 << 20).unwrap();
    let out = malscanit(dir.path(), &["--max-size", "1", "good"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("big.php} (not scanned: larger than --max-size (1 MB))"));
    assert_eq!(malscanit(dir.path(), &["good"]).status.code(), Some(0));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = dir.path().join("good/a.php");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&locked).is_err() {
            // root can read it anyway
            assert_eq!(malscanit(dir.path(), &["good"]).status.code(), Some(2));
        }
    }
}

#[cfg(unix)]
#[test]
fn symlink_loops_end() {
    // good/loop leads back to the top, and so to bad/.
    assert_eq!(malscanit(site().path(), &["-l", "good"]).status.code(), Some(1));
}

#[test]
fn order_does_not_depend_on_jobs() {
    let dir = site();
    for i in 0..300 {
        fs::write(dir.path().join(format!("good/{i}.php")), "<?php ".repeat(i * 7 % 500)).unwrap();
    }
    let one = malscanit(dir.path(), &["--disable-stats", "--jobs", "1", "."]).stdout;
    let many = malscanit(dir.path(), &["--disable-stats", "--jobs", "16", "."]).stdout;
    assert!(one == many && one.len() > 1000);
}

#[test]
fn location_is_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &[u8]| {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let photo = [&b"\xff\xd8\xff"[..], &[7; 200_000], b"<?php echo 1;"].concat();
    write("index.php", b"<?php include 'pages/home.php';");
    write("pages/home.php", b"<?php mail($a, $b, $c);");
    write("images/a.png", b"\x89PNG");
    write("images/b.png", b"\x89PNG");
    write("images/thumb.php", b"<?php imagejpeg(imagecreatefromjpeg('a.jpg'));");
    write("images/wp/x.php", b"<?php mail($a, $b, $c);");
    write("uploads/2024/y.php", b"<?php include 'a.css';");
    write("uploads/index.php", b"<?php // Silence is golden.");
    write("uploads/photo.jpg", &photo);
    write("uploads/shell.php", SHELL.as_bytes());

    let run = |args: &[&str]| {
        let out = malscanit(dir.path(), &[args, &["-k", "--disable-stats", "-o", "%F %P %C\n", "."]].concat());
        let root = fs::canonicalize(dir.path()).unwrap().display().to_string();
        let text = String::from_utf8(out.stdout).unwrap().replace('\\', "/");
        let places = [root.replace('\\', "/"), dir.path().display().to_string().replace('\\', "/")];
        places.iter().fold(text, |t, p| t.replace(&format!("{p}/"), ""))
    };
    let text = run(&["--location"]);
    let lines: Vec<_> = text.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[0].contains("images/wp/x.php [place:code] # Uses mail(), in a folder that is not"), "{text}");
    assert!(lines[1].contains("uploads/photo.jpg [place:disguised]"), "{text}");
    assert!(lines[2].contains("uploads/shell.php") && lines[2].ends_with("; in a folder for uploaded files (uploads)"));
    assert!(lines[3].contains("uploads/2024/y.php [place:unwanted]"), "{text}");
    assert_eq!(run(&[]).lines().filter(|l| !l.is_empty()).count(), 1);
}

/// A break-in that keeps spare copies of its files under harmless names.
#[test]
fn finds_spare_copies() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
    let settings = "<IfModule mod_rewrite.c>\nRewriteEngine On\n</IfModule>\n";
    let chosen = "<FilesMatch '.(py|php|PHP|Php|PHp)$'>\nDeny from all\n</FilesMatch>\n";
    write(".htaccess", &format!("{settings}{chosen}"));
    write("a.min.css", &format!("{settings}{chosen}"));
    write("b.png", settings);
    write("c.min.js", "<?php move_uploaded_file($a, $b);");
    // Harmless.
    write("d.css", "<?php header('Content-Type: text/css'); ?> a { color: red }");
    write("e.js", "var a = '<?php eval($x);';");
    write("f.js", "<!-- hides this from old browsers\nvar a = 1;");
    fs::create_dir(dir.path().join("sub")).unwrap();
    write("sub/.htaccess", settings);

    let out = malscanit(dir.path(), &["--site", "--disable-stats", "."]);
    let text = String::from_utf8(out.stdout).unwrap();
    let found = |name: &str, rating: &str| text.lines().any(|l| l.starts_with(rating) && l.contains(name));
    assert_eq!(text.lines().filter(|l| !l.is_empty()).count(), 4, "{text}");
    for (name, rating) in
        [(".htaccess", "# HIGH"), ("a.min.css", "# HIGH"), ("b.png", "# HIGH"), ("c.min.js", "# MEDIUM")]
    {
        assert!(found(name, rating), "{name}: {text}");
    }
}

#[test]
fn save() {
    let dir = site();
    let names = || {
        let mut names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.retain(|n| n != "good" && n != "bad");
        names.into_iter().map(|n| n.into_string().unwrap()).collect::<Vec<_>>()
    };
    let out = malscanit(dir.path(), &["-k", "--save", "bad"]);
    assert_eq!((out.status.code(), &out.stdout[..]), (Some(1), &b""[..]), "{out:?}");
    let [name] = &names()[..] else { panic!("{:?}", names()) };
    assert!(name.starts_with("scan_results-20") && name.ends_with(".txt"), "{name}");
    let text = fs::read_to_string(dir.path().join(name)).unwrap();
    assert!(text.starts_with("# ER # {") && text.contains("Total malware identified: 1\n"), "{text}");
    fs::remove_file(dir.path().join(name)).unwrap();

    // A link is replaced, not followed.
    fs::write(dir.path().join("bad/precious"), "keep").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("bad/precious", dir.path().join("r.txt")).unwrap();
    for _ in 0..2 {
        malscanit(dir.path(), &["--save=r.txt", "good"]);
        assert_eq!(names(), ["r.txt"]);
        assert!(fs::symlink_metadata(dir.path().join("r.txt")).unwrap().is_file());
    }
    assert_eq!(fs::read_to_string(dir.path().join("bad/precious")).unwrap(), "keep");

    assert_eq!(malscanit(dir.path(), &["--save=none/r.txt", "good"]).status.code(), Some(2));
    assert_eq!(names(), ["r.txt"]);
}

#[test]
fn rates_files_and_shows_the_worst_first() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
    write("a.php", "<?php $t = 1; eval('?>' . $t);");
    write("b.php", "<?php @eval($t);");
    write("c.php", "<?php\n@eval($_POST['x']); eval('?>' . $t);");
    write("d.php", "<?php echo 1;");

    let out = malscanit(dir.path(), &["--rate", "-k", "-c", "-L", "."]);
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<_> = text.lines().collect();
    for (line, start, name) in [(0, "# HIGH # ", "c.php"), (1, "# MEDIUM # ", "b.php"), (2, "# LOW # ", "a.php")] {
        assert!(lines[line].starts_with(start) && lines[line].contains(name), "{text}");
    }
    assert!(lines[0].contains("# Request data run as code") && lines[0].ends_with(" # 2"), "{text}");
    assert!(lines[0].contains("; also: ") && lines[0].contains(" more sign"), "{text}");
    assert!(text.contains("\nRated high: 1, medium: 1, low: 1\n"), "{text}");

    let out = malscanit(dir.path(), &["--rate", "-k", "--json", "c.php"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(r#""severity":"high""#), "{text}");
}

#[test]
fn each_site_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = dir.path().join("web").join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    write("a.com/index.php", "<?php echo 1;");
    write("b.com/x.php", "<?php @eval($t);");
    write("c.com/x.php", SHELL);
    write("c.com/y.php", SHELL);
    let each = |args: &[&str]| {
        let out = malscanit(dir.path(), &[&["--rate", "--location", "-k", "-c", "--each", "web"], args].concat());
        (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap(), out.status.code())
    };
    let sites = |text: &str| {
        let lines = text.lines().filter(|l| l.starts_with("# SITE # "));
        lines.map(|l| l.rsplit(['/', '\\']).next().unwrap().to_string()).collect::<Vec<_>>()
    };
    let (text, errors, status) = each(&[]);
    let want = [
        "c.com # 2 of 2 files need a look (2 high, 0 medium, 0 low)",
        "b.com # 1 of 1 file needs a look (0 high, 1 medium, 0 low)",
        "a.com # nothing found in 1 file",
    ];
    assert_eq!((sites(&text), status), (want.map(String::from).to_vec(), Some(1)), "{text}{errors}");
    assert!(errors.contains("All sites: 3 of 4 files need a look"), "{errors}");

    // What is outside the sites counts too, and hidden folders are not sites.
    write("loose.php", "<?php echo 1;");
    write(".x/z.php", "<?php readfile('a');");
    let (text, _, _) = each(&["--save=r.txt"]);
    assert_eq!(sites(&text).len(), 4, "{text}");
    assert!(text.contains("web (outside its sites) # 1 of 2 files needs a look (0 high, 1 medium"), "{text}");
    let saved = |path: &str| fs::read_to_string(dir.path().join("web").join(path)).unwrap();
    assert!(saved("c.com/r.txt").starts_with("# HIGH # ") && !saved("c.com/r.txt").contains("b.com"));
    assert!(saved("a.com/r.txt").contains("Total malware identified: 0"));
    assert!(saved("r.txt").contains("in a hidden folder (.x)") && !saved("r.txt").contains("c.com"));

    let (text, _, _) = each(&["--json", "--disable-stats"]);
    assert!(text.lines().all(|l| l.starts_with(r#"{"site":""#)), "{text}");

    // A folder that cannot hold its report does not stop the others.
    fs::remove_file(dir.path().join("web/c.com/r.txt")).unwrap();
    fs::create_dir(dir.path().join("web/c.com/r.txt")).unwrap();
    write("index.html", "");
    let (text, errors, _) = each(&["--save=r.txt"]);
    assert_eq!(sites(&text).len(), 3, "{text}");
    assert!(errors.contains("c.com was not scanned: cannot save") && errors.contains("may be one site"), "{errors}");

    assert_eq!(each(&["--save=../r.txt"]).2, Some(2));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("c.com", dir.path().join("web/d.com")).unwrap();
        let (text, errors, _) = each(&[]);
        assert!(!text.contains("d.com") && errors.contains("d.com is a link"), "{text}{errors}");
    }
}

#[test]
fn save_in_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    for path in ["one/a.com", "one/b.com", "two/a.com", "reports"] {
        fs::create_dir_all(dir.path().join(path)).unwrap();
    }
    fs::write(dir.path().join("one/a.com/x.php"), SHELL).unwrap();
    fs::write(dir.path().join("one/loose.php"), "<?php echo 1;").unwrap();
    let reports = || {
        let names = fs::read_dir(dir.path().join("reports")).unwrap().map(|e| e.unwrap().file_name());
        let mut names: Vec<_> = names.map(|n| n.into_string().unwrap()).collect();
        names.sort();
        // Without the date.
        names.iter().map(|n| n.replace(|c: char| c.is_ascii_digit(), "")).collect::<Vec<_>>()
    };
    assert_eq!(malscanit(dir.path(), &["--save=reports", "one/a.com"]).status.code(), Some(1));
    assert_eq!(reports(), ["scan_results-a.com-.txt"]);
    let out = malscanit(dir.path(), &["--each", "--save=reports", "one", "two"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let want = ["a.com-..txt", "a.com-.txt", "b.com-.txt", "one-outside-sites-.txt"];
    assert_eq!(reports(), want.map(|n| format!("scan_results-{n}")));
    assert_eq!(fs::read_dir(dir.path().join("one/a.com")).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let write = |name: &str, text: &str| {
        fs::create_dir_all(p.join(name).parent().unwrap()).unwrap();
        fs::write(p.join(name), text).unwrap();
    };
    write("web/one/index.php", SHELL);
    write("web/one/images/a b\n.php", SHELL);
    write("web/two/fine.php", "<?php echo 1;\n");
    write("web/two/copy.txt", "known bad");
    write("known", "known bad");
    let run = |args: &[&str]| {
        let out = malscanit(p, &[&["quarantine"], args].concat());
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    };

    let (status, text) = run(&["list", "--each", "--like", "known", "web", "list"]);
    assert_eq!(status, 0, "{text}");
    let list = fs::read_to_string(p.join("list")).unwrap();
    let files: Vec<_> = list.lines().filter(|l| !l.starts_with('#')).map(|l| l.split('\t').collect::<Vec<_>>()).collect();
    let files: Vec<_> = files.iter().map(|f| (f[0], f[1], f[3])).collect();
    let want = [
        ("HIGH", "-", "one/images/a b\\x0a.php"),
        ("HIGH", "REPLACE", "one/index.php"),
        ("SAME", "-", "two/copy.txt"),
    ];
    assert_eq!(files, want, "{list}");
    assert!(p.join("web/one/index.php").exists(), "a list must change nothing");
    assert_eq!(run(&["list", "web", "list"]).0, 2, "must not replace a list");

    // The user leaves one alone, and one changes.
    fs::write(p.join("list"), list.replace("SAME", " #SAME")).unwrap();
    write("web/one/index.php", "<?php // cleaned\n");
    let (status, text) = run(&["move", "web", "list", "q"]);
    assert_eq!(status, 2, "{text}");
    assert!(text.contains("one/index.php: it has changed") && text.contains("1 files moved to q, 1 skipped"), "{text}");
    assert!(p.join("web/one/index.php").exists() && p.join("web/two/copy.txt").exists());
    assert!(!p.join("web/one/images/a b\n.php").exists());

    let (status, text) = run(&["undo", "web", "q", "web/one/images/a b\n.php"]);
    assert_eq!(status, 0, "{text}");
    assert_eq!(fs::read_to_string(p.join("web/one/images/a b\n.php")).unwrap(), SHELL);
    assert_eq!(run(&["--help"]).0, 0);
    assert_eq!(run(&[]).0, 2);
}
