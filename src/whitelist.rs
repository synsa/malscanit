//! MD5 hashes of known-good files.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Result;

pub type Md5 = [u8; 16];

/// MD5 is used only because the whitelist databases are keyed by it.
pub fn md5(data: &[u8]) -> Md5 {
    md5::Md5::digest(data).into()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses the first 32 bytes of `text`.
fn parse_md5(text: &[u8]) -> Option<Md5> {
    let digit = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    let mut out = [0; 16];
    for (byte, pair) in out.iter_mut().zip(text.get(..32)?.chunks_exact(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

#[derive(Debug, Default)]
pub struct Whitelist {
    hashes: Vec<Md5>, // sorted
}

impl Whitelist {
    fn extend(&mut self, new: impl IntoIterator<Item = Md5>) -> usize {
        let before = self.hashes.len();
        self.hashes.extend(new);
        self.hashes.sort_unstable();
        self.hashes.dedup();
        self.hashes.len() - before
    }

    pub fn contains(&self, hash: &Md5) -> bool {
        self.hashes.binary_search(hash).is_ok()
    }

    /// Adds the hash in the first 32 characters of each line. Other lines are
    /// ignored. Returns how many hashes were new.
    pub fn add_lines(&mut self, text: &[u8]) -> usize {
        self.extend(text.split(|&b| b == b'\n').filter_map(parse_md5))
    }

    /// Adds the checksums of a WordPress release, from api.wordpress.org.
    pub fn add_wordpress(&mut self, version: &str) -> Result<()> {
        let parts: Vec<_> = version.split('.').collect();
        let number = |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if !(2..=3).contains(&parts.len()) || !parts.iter().all(number) {
            return Err(format!("invalid WordPress version: {version}").into());
        }
        let url = format!("https://api.wordpress.org/core/checksums/1.0/?version={version}");
        self.add_wordpress_json(&http_get(&url)?)
    }

    fn add_wordpress_json(&mut self, json: &[u8]) -> Result<()> {
        // {"checksums": {file: md5}}, or the same nested under the version, or false.
        fn collect(value: &Value, out: &mut Vec<Md5>) {
            match value {
                Value::Object(map) => map.values().for_each(|v| collect(v, out)),
                Value::String(s) if s.len() == 32 => out.extend(parse_md5(s.as_bytes())),
                _ => {}
            }
        }
        let response: Value = serde_json::from_slice(json)?;
        let mut hashes = Vec::new();
        collect(&response["checksums"], &mut hashes);
        if hashes.is_empty() {
            return Err("no checksums returned for that WordPress version".into());
        }
        self.extend(hashes);
        Ok(())
    }

    /// Adds scr34m's database of open-source projects, downloading it only when
    /// it has changed. Returns how many hashes were new.
    pub fn add_combined(&mut self) -> Result<usize> {
        const BASE: &str = "https://scr34m.github.io/php-malware-scanner/database/compressed";
        let published = String::from_utf8(http_get(&format!("{BASE}.sha256"))?)?;
        let want = published.split_whitespace().next().unwrap_or_default();
        let is_current = |data: &[u8]| hex(&Sha256::digest(data)) == want;

        let file = cache_dir()?.join("whitelist.dat");
        let data = match std::fs::read(&file) {
            Ok(data) if is_current(&data) => data,
            _ => {
                let data = http_get(&format!("{BASE}.dat"))?;
                if !is_current(&data) {
                    return Err("combined whitelist: checksum mismatch".into());
                }
                replace_file(&file, &data).map_err(|e| format!("{}: {e}", file.display()))?;
                data
            }
        };
        let mut text = Vec::new();
        flate2::read::GzDecoder::new(&data[..]).take(1 << 30).read_to_end(&mut text)?;
        Ok(self.add_lines(&text))
    }
}

fn http_get(url: &str) -> Result<Vec<u8>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent("malscanit")
        .build()
        .into();
    let fetch = || agent.get(url).call()?.body_mut().with_config().limit(256 << 20).read_to_vec();
    fetch().map_err(|e| format!("cannot download {url}: {e}").into())
}

fn cache_dir() -> Result<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let base = var("XDG_CACHE_HOME").or_else(|| var("HOME").map(|h| h.join(".cache")));
    Ok(base.ok_or("set HOME or XDG_CACHE_HOME to use --combined-whitelist")?.join("malscanit"))
}

/// Writes through a temporary file, so readers never see a partial one.
fn replace_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let mut wl = Whitelist::default();
        let text = b"900150983cd24fb0d6963f7d28e17f72 abc.php\nshort\nzz0150983cd24fb0d6963f7d28e17f72\n";
        assert_eq!(wl.add_lines(text), 1);
        assert!(wl.contains(&md5(b"abc")) && !wl.contains(&md5(b"abd")));
    }

    #[test]
    fn wordpress_responses() {
        let hash = "900150983cd24fb0d6963f7d28e17f72";
        for json in [
            format!(r#"{{"checksums":{{"a.php":"{hash}"}}}}"#),
            format!(r#"{{"checksums":{{"4.9":{{"a.php":"{hash}"}}}}}}"#),
        ] {
            let mut wl = Whitelist::default();
            wl.add_wordpress_json(json.as_bytes()).unwrap();
            assert!(wl.contains(&md5(b"abc")));
        }
        assert!(Whitelist::default().add_wordpress_json(br#"{"checksums":false}"#).is_err());
        for bad in ["", "6", "6.", "6.4.1.2", "6.4&x=1", "a.b"] {
            assert!(Whitelist::default().add_wordpress(bad).is_err(), "{bad}");
        }
    }
}
