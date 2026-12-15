//! Checks definitions/patterns_extra_re.txt against samples.

use std::collections::HashSet;
use std::ops::ControlFlow;

use malscanit::matcher::RegexSet;
use malscanit::rules::EXTRA_REGEX;

/// Splits a sample file on its `=== name` lines.
fn samples(text: &str) -> Vec<(&str, &str)> {
    text.split("\n=== ").skip(1).map(|s| s.split_once('\n').unwrap()).collect()
}

fn matches(rules: &RegexSet, text: &str) -> Vec<String> {
    let mut found = vec![];
    let incomplete = rules.find(text.as_bytes(), &mut |rule, _| {
        found.push(String::from_utf8(rule.pattern.clone()).unwrap());
        ControlFlow::Continue(())
    });
    assert_eq!(incomplete, 0);
    found
}

#[test]
fn every_rule_matches_a_malicious_sample() {
    let list = EXTRA_REGEX.rules(None).unwrap();
    let rules = RegexSet::new(list.clone()).unwrap();
    let hit: HashSet<_> = samples(include_str!("signatures/malicious.txt"))
        .into_iter()
        .flat_map(|(_, code)| matches(&rules, code))
        .collect();
    for rule in list {
        let pattern = String::from_utf8(rule.pattern).unwrap();
        assert!(hit.contains(&pattern), "no sample for: {pattern}");
        assert!(rule.comment.len() > 10, "no description for: {pattern}");
    }
}

#[test]
fn malicious_samples_are_detected() {
    let scanner = malscanit::scanner::Scanner::new(Default::default(), Default::default()).unwrap();
    let missed: Vec<_> = samples(include_str!("signatures/malicious.txt"))
        .into_iter()
        .filter(|(_, code)| match scanner.scan_content(code.as_bytes(), 0) {
            malscanit::scanner::Outcome::Scanned { matches, .. } => matches.is_empty(),
            _ => true,
        })
        .map(|(name, _)| name)
        .collect();
    assert!(missed.is_empty(), "missed: {missed:?}");
}

#[test]
fn ordinary_code_is_not_flagged() {
    let rules = RegexSet::new(EXTRA_REGEX.rules(None).unwrap()).unwrap();
    for (name, code) in samples(include_str!("signatures/benign.txt")) {
        assert_eq!(matches(&rules, code), Vec::<String>::new(), "{name}");
    }
}
