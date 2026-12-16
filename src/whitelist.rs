//! MD5 hashes of known-good files.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Result, platform};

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
    for (byte, pair) in out.iter_mut().zip(text.get(..32)?.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// True for a released version, such as 6.4 or 6.4.1.
pub fn is_wordpress_version(version: &str) -> bool {
    let number = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    (2..=3).contains(&version.split('.').count()) && version.split('.').all(number)
}

/// True for a language code, such as fr_FR or de_DE_formal.
pub fn is_locale(locale: &str) -> bool {
    (2..=20).contains(&locale.len()) && locale.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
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

    pub fn add_hashes(&mut self, hashes: impl IntoIterator<Item = Md5>) {
        self.extend(hashes);
    }

    /// Adds scr34m's database of open-source projects, downloading it only when
    /// it has changed. Returns how many hashes were new.
    pub fn add_combined(&mut self) -> Result<usize> {
        const BASE: &str = "https://scr34m.github.io/php-malware-scanner/database/compressed";
        let published = String::from_utf8(http_get(&format!("{BASE}.sha256"))?)?;
        let want = published.split_whitespace().next().unwrap_or_default();
        let is_current = |data: &[u8]| hex(&Sha256::digest(data)) == want;

        let file = platform::cache_dir().ok_or("no home folder to keep the combined whitelist in")?.join("whitelist.dat");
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

/// Downloads the files of a WordPress release and their checksums from
/// api.wordpress.org. Translated packages have some different files.
pub fn wordpress_files(version: &str, locale: &str) -> Result<HashMap<String, Md5>> {
    if !is_wordpress_version(version) || !is_locale(locale) {
        return Err(format!("invalid WordPress version or language: {version} {locale}").into());
    }
    let url = format!("https://api.wordpress.org/core/checksums/1.0/?version={version}&locale={locale}");
    parse_wordpress_files(&http_get(&url)?)
}

/// Reads `{"checksums": {file: md5}}`. It is `false` for an unknown release.
fn parse_wordpress_files(json: &[u8]) -> Result<HashMap<String, Md5>> {
    let response: Value = serde_json::from_slice(json)?;
    let files: HashMap<_, _> = response["checksums"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(file, hash)| Some((file.clone(), parse_md5(hash.as_str()?.as_bytes())?)))
        .collect();
    if files.is_empty() {
        return Err("wordpress.org has no checksums for that version and language".into());
    }
    Ok(files)
}

fn http_get(url: &str) -> Result<Vec<u8>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent("malscanit")
        .build()
        .into();
    let fetch = || agent.get(url).call()?.body_mut().with_config().limit(256 << 20).read_to_vec();
    fetch().map_err(|e| format!("cannot download {url}: {e}").into())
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
        let json = br#"{"checksums":{"a.php":"900150983cd24fb0d6963f7d28e17f72"}}"#;
        assert_eq!(parse_wordpress_files(json).unwrap()["a.php"], md5(b"abc"));
        for bad in [r#"{"checksums":false}"#, "{}", "[]", "x"] {
            assert!(parse_wordpress_files(bad.as_bytes()).is_err(), "{bad}");
        }
        for bad in ["", "6", "6.", "6.4.1.2", "6.4&x=1", "a.b"] {
            assert!(wordpress_files(bad, "en_US").is_err(), "{bad}");
        }
        for bad in ["", "x", "en_US&x=1", "../.."] {
            assert!(wordpress_files("6.4", bad).is_err(), "{bad}");
        }
    }
}
