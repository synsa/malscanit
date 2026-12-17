//! Literal, regex and entropy matching over raw bytes.

use std::ops::ControlFlow;

use aho_corasick::AhoCorasick;
use pcre2::bytes::{Regex, RegexBuilder};

use crate::Result;
use crate::rules::Rule;

/// Receives each match with its byte offset, and decides whether to go on.
pub type OnMatch<'a> = dyn FnMut(&Rule, usize) -> ControlFlow<()> + 'a;

/// Finds many literal strings in one pass. Matches are reported in rule order,
/// each with the offset of its first occurrence.
pub struct LiteralSet {
    rules: Vec<Rule>,
    automaton: AhoCorasick,
}

impl LiteralSet {
    pub fn new(rules: Vec<Rule>, ignore_case: bool) -> Result<Self> {
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(ignore_case)
            .build(rules.iter().map(|r| &r.pattern))?;
        Ok(Self { rules, automaton })
    }

    pub fn find(&self, text: &[u8], on_match: &mut OnMatch) {
        let mut first: Vec<Option<usize>> = Vec::new(); // allocated on the first hit
        for m in self.automaton.find_overlapping_iter(text) {
            if first.is_empty() {
                first.resize(self.rules.len(), None);
            }
            first[m.pattern().as_usize()].get_or_insert(m.start());
        }
        for (rule, offset) in self.rules.iter().zip(first) {
            if let Some(offset) = offset
                && on_match(rule, offset).is_break()
            {
                return;
            }
        }
    }
}

/// PCRE2 patterns, compiled with the same options as PHP's `/.../im`.
pub struct RegexSet {
    rules: Vec<(Rule, Regex)>,
}

impl RegexSet {
    pub fn new(rules: Vec<Rule>) -> Result<Self> {
        let compile = |rule: Rule| {
            let describe = |e: &dyn std::fmt::Display| {
                format!("bad regex '{}': {e}", String::from_utf8_lossy(&rule.pattern))
            };
            let pattern = std::str::from_utf8(&rule.pattern).map_err(|e| describe(&e))?;
            let regex = RegexBuilder::new()
                .caseless(true)
                .multi_line(true)
                .jit_if_available(true)
                .max_jit_stack_size(Some(8 << 20))
                .build(pattern)
                .map_err(|e| describe(&e))?;
            Ok((rule, regex))
        };
        Ok(Self { rules: rules.into_iter().map(compile).collect::<Result<_>>()? })
    }

    /// Returns how many rules could not be checked against the whole text
    /// because of a PCRE2 resource limit.
    pub fn find(&self, text: &[u8], on_match: &mut OnMatch) -> usize {
        let mut failures = 0;
        for (rule, regex) in &self.rules {
            match regex.find(text) {
                Ok(None) => {}
                Err(_) => match find_in_windows(regex, text) {
                    Some(offset) if on_match(rule, offset).is_break() => break,
                    Some(_) => {}
                    None => failures += 1,
                },
                Ok(Some(m)) => {
                    if on_match(rule, m.start()).is_break() {
                        break;
                    }
                }
            }
        }
        failures
    }
}

/// Retries a regex that hit a limit on overlapping pieces of the text. Long runs
/// of `chr(1).chr(2).` exhaust PCRE2's stack, and must not hide a file that way.
fn find_in_windows(regex: &Regex, text: &[u8]) -> Option<usize> {
    const WINDOW: usize = 64 << 10;
    (0..text.len()).step_by(WINDOW / 2).find_map(|start| {
        let window = &text[start..text.len().min(start + WINDOW)];
        regex.find(window).ok().flatten().map(|m| start + m.start())
    })
}

/// Entropy in bits per byte.
pub fn shannon_entropy(s: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in s {
        counts[usize::from(b)] += 1;
    }
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| n as f64 / s.len() as f64)
        .map(|p| -p * p.log2())
        .sum()
}

/// First string matching `["']([^"'\s]{40,})["']` whose entropy is at least
/// `threshold`, as (entropy, offset).
pub fn find_high_entropy_string(text: &[u8], threshold: f64) -> Option<(f64, usize)> {
    let is_quote = |b: &u8| matches!(b, b'"' | b'\'');
    let is_stop = |b: &u8| is_quote(b) || matches!(b, b' ' | b'\t'..=b'\r');
    let mut open = text.iter().position(is_quote)?;
    loop {
        let start = open + 1;
        let end = start + text[start..].iter().position(is_stop)?;
        let mut resume = end;
        if is_quote(&text[end]) && end - start >= 40 {
            let entropy = shannon_entropy(&text[start..end]);
            if entropy >= threshold {
                return Some((entropy, open));
            }
            resume = end + 1;
        }
        open = resume + text[resume..].iter().position(is_quote)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::severity::Sign;

    fn rules(patterns: &[&str]) -> Vec<Rule> {
        patterns.iter().map(|p| Rule { pattern: p.as_bytes().to_vec(), comment: vec![], sign: Sign::Medium }).collect()
    }

    fn found(set: &LiteralSet, text: &str) -> Vec<(String, usize)> {
        let mut out = vec![];
        set.find(text.as_bytes(), &mut |r, at| {
            out.push((String::from_utf8_lossy(&r.pattern).into_owned(), at));
            ControlFlow::Continue(())
        });
        out
    }

    #[test]
    fn literals_report_rule_order_and_first_offset() {
        let set = LiteralSet::new(rules(&["hers", "he", "she", "zz"]), false).unwrap();
        assert_eq!(found(&set, "ushers he"), [("hers".into(), 2), ("he".into(), 2), ("she".into(), 1)]);
        assert_eq!(found(&set, "USHERS"), []);
        let set = LiteralSet::new(rules(&["EvAl"]), true).unwrap();
        assert_eq!(found(&set, "x eVaL"), [("EvAl".into(), 2)]);
    }

    #[test]
    fn regexes_match_bytes_and_lines() {
        let set = RegexSet::new(rules(&[r"\x9C\xAD", "^b$"])).unwrap();
        let mut offsets = vec![];
        let failures = set.find(b"a\nB\n\x9C\xAD", &mut |_, at| {
            offsets.push(at);
            ControlFlow::Continue(())
        });
        assert_eq!((failures, offsets), (0, vec![4, 2]));
        assert!(RegexSet::new(rules(&["("])).is_err());
    }

    #[test]
    fn padding_does_not_hide_a_match() {
        let set = RegexSet::new(rules(&[r"(chr\(\d+\^\d+\)\.){4,}"])).unwrap();
        let text = format!("<?php {}", "chr(1^2).".repeat(2 << 20));
        let mut offsets = vec![];
        let failures = set.find(text.as_bytes(), &mut |_, at| {
            offsets.push(at);
            ControlFlow::Continue(())
        });
        assert_eq!((failures, offsets), (0, vec![6]));
    }

    #[test]
    fn entropy() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"abcd"), 2.0);
        let mixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let hit = find_high_entropy_string(format!("$a='x'; $b='{mixed}';").as_bytes(), 5.3);
        assert_eq!(hit.unwrap().1, 11);
        assert!(find_high_entropy_string(format!("'{}'", "a".repeat(80)).as_bytes(), 5.3).is_none());
        assert!(find_high_entropy_string(format!("'{}'", &mixed[..39]).as_bytes(), 1.0).is_none());
        assert!(find_high_entropy_string(b"'", 1.0).is_none());
    }
}
