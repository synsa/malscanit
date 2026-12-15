//! Puts the git commit into the version number.

use std::path::Path;
use std::process::Command;

fn main() {
    // The container build has no .git folder, so the Makefile passes the commit.
    println!("cargo:rerun-if-env-changed=MALSCANIT_COMMIT");
    // .git/logs/HEAD changes with every commit and checkout. Naming a file that
    // is missing would rebuild every time.
    for path in ["build.rs", "Cargo.toml", "Cargo.lock", "src", "definitions", "base64_patterns", "whitelist.txt", ".git/logs/HEAD"] {
        if Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let commit = std::env::var("MALSCANIT_COMMIT").ok().filter(|c| !c.is_empty()).or_else(from_git);
    let version = env!("CARGO_PKG_VERSION");
    println!("cargo:rustc-env=MALSCANIT_VERSION={version} ({})", commit.as_deref().unwrap_or("unknown commit"));
}

/// The short commit, with "-dirty" if tracked files have uncommitted changes.
fn from_git() -> Option<String> {
    if !Path::new(".git").exists() {
        return None; // do not report a repository this folder happens to be inside
    }
    let args = ["describe", "--always", "--dirty", "--abbrev=7", "--exclude=*"];
    let out = Command::new("git").args(args).output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}
