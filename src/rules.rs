//! Signature files: one pattern per line, `#` in column 0 starts a comment.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;

use crate::severity::Sign;
use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub pattern: Vec<u8>,
    /// The last comment line seen before the pattern.
    pub comment: Vec<u8>,
    /// How much a match says; set from the comment when the rules are loaded.
    pub sign: Sign,
}

/// A signature file, with the copy compiled into the binary.
pub struct Asset {
    pub name: &'static str,
    embedded: &'static [u8],
}

macro_rules! asset {
    ($name:literal) => {
        Asset { name: $name, embedded: include_bytes!(concat!("../", $name)) }
    };
}

pub const RAW: Asset = asset!("definitions/patterns_raw.txt");
pub const IRAW: Asset = asset!("definitions/patterns_iraw.txt");
pub const REGEX: Asset = asset!("definitions/patterns_re.txt");
/// Upstream rules that are used only with `--strict`. Optional, as below.
pub const NOISY: Asset = asset!("definitions/noisy.txt");
/// Plain-language descriptions of the upstream rules. Optional, as below.
pub const DESCRIPTIONS: Asset = asset!("definitions/descriptions.txt");
/// Rules of our own. Optional in a rules directory, so that a
/// php-malware-scanner checkout works as one.
pub const EXTRA_REGEX: Asset = asset!("definitions/patterns_extra_re.txt");
pub const BASE64_FUNCTIONS: Asset = asset!("base64_patterns/php_functions.txt");
pub const BASE64_KEYWORDS: Asset = asset!("base64_patterns/php_keywords.txt");
pub const WHITELIST: Asset = asset!("whitelist.txt");

impl Asset {
    /// Reads the file from `rules_dir`, or returns the embedded copy.
    pub fn read(&self, rules_dir: Option<&Path>) -> Result<Vec<u8>> {
        match rules_dir {
            None => Ok(self.embedded.to_vec()),
            Some(dir) => {
                let path = dir.join(self.name);
                std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()).into())
            }
        }
    }

    pub fn is_available(&self, rules_dir: Option<&Path>) -> bool {
        rules_dir.is_none_or(|dir| dir.join(self.name).exists())
    }

    pub fn rules(&self, rules_dir: Option<&Path>) -> Result<Vec<Rule>> {
        let rules = parse(&self.read(rules_dir)?);
        if rules.is_empty() {
            return Err(format!("no rules found in {}", self.name).into());
        }
        Ok(rules)
    }
}

/// Trims the same bytes as PHP's `trim()`.
fn trim(mut s: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0B);
    while let [first, rest @ ..] = s
        && blank(first)
    {
        s = rest;
    }
    while let [rest @ .., last] = s
        && blank(last)
    {
        s = rest;
    }
    s
}

pub fn parse(text: &[u8]) -> Vec<Rule> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut seen: HashMap<&[u8], usize> = HashMap::new();
    let mut comment: &[u8] = b"";
    for line in text.split(|&b| b == b'\n') {
        let pattern = trim(line);
        if pattern.is_empty() {
            continue;
        }
        if line[0] == b'#' {
            comment = pattern;
            continue;
        }
        // A repeated pattern keeps its first position and its last comment.
        match seen.entry(pattern) {
            Entry::Occupied(e) => rules[*e.get()].comment = comment.to_vec(),
            Entry::Vacant(e) => {
                e.insert(rules.len());
                rules.push(Rule { pattern: pattern.to_vec(), comment: comment.to_vec(), sign: Sign::Medium });
            }
        }
    }
    rules
}

/// Replaces upstream comments, which are written for developers. Keys are rules
/// copied exactly, or `> ` and the comment above a group of rules.
#[derive(Default)]
pub struct Descriptions(HashMap<Vec<u8>, Vec<u8>>);

impl Descriptions {
    pub fn load(rules_dir: Option<&Path>) -> Result<Self> {
        if !DESCRIPTIONS.is_available(rules_dir) {
            return Ok(Self::default());
        }
        Ok(Self(DESCRIPTIONS.rules(rules_dir)?.into_iter().map(|r| (r.pattern, r.comment)).collect()))
    }

    fn group_key(comment: &[u8]) -> Vec<u8> {
        [b"> ", trim(comment.strip_prefix(b"#").unwrap_or(comment))].concat()
    }

    pub fn get(&self, rule: &Rule) -> Option<&Vec<u8>> {
        self.0.get(&rule.pattern).or_else(|| self.0.get(&Self::group_key(&rule.comment)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Upstream updates must not bring back descriptions that only developers
    /// understand, or leave unused ones behind.
    #[test]
    fn every_upstream_rule_has_a_plain_description() {
        let descriptions = Descriptions::load(None).unwrap();
        let mut unused: std::collections::HashSet<_> = descriptions.0.keys().cloned().collect();
        for rule in [RAW, IRAW, REGEX].iter().flat_map(|a| a.rules(None).unwrap()) {
            let name = String::from_utf8_lossy(&rule.pattern).into_owned();
            assert!(descriptions.get(&rule).is_some(), "add to descriptions.txt: {name}");
            unused.remove(&rule.pattern);
            unused.remove(&Descriptions::group_key(&rule.comment));
        }
        let unused: Vec<_> = unused.iter().map(|k| String::from_utf8_lossy(k)).collect();
        assert!(unused.is_empty(), "remove from descriptions.txt: {unused:?}");
    }

    #[test]
    fn parses_comments_blanks_and_duplicates() {
        let rules = parse(b"# one\nfoo \r\n\n#two\nbar\n #x\nfoo\n");
        let seen: Vec<_> = rules.iter().map(|r| (&r.pattern[..], &r.comment[..])).collect();
        assert_eq!(seen, [(&b"foo"[..], &b"#two"[..]), (b"bar", b"#two"), (b"#x", b"#two")]);
    }

    /// Catches entries left behind when the upstream files are updated.
    #[test]
    fn noisy_rules_exist() {
        let all: Vec<_> = [RAW, IRAW, REGEX].iter().flat_map(|a| a.rules(None).unwrap()).collect();
        for noisy in NOISY.rules(None).unwrap() {
            let name = String::from_utf8_lossy(&noisy.pattern);
            assert!(all.iter().any(|r| r.pattern == noisy.pattern), "not an upstream rule: {name}");
        }
    }

    #[test]
    fn embedded_files_load() {
        for asset in [RAW, IRAW, REGEX, EXTRA_REGEX, BASE64_FUNCTIONS, BASE64_KEYWORDS] {
            assert!(!asset.rules(None).unwrap().is_empty());
        }
        assert!(RAW.rules(Some(Path::new("/nonexistent"))).is_err());
    }
}
