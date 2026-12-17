//! Combines everything found in one file into a rating, so that the worst files come
//! first. One sign is often chance; several different ones seldom are.

use serde::Serialize;

use crate::place::Place;
use crate::scanner::Match;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Often harmless.
    Low,
    /// Could be malware, a security hole or unusual software.
    Medium,
    /// Very likely malware.
    High,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// How much one finding says. The order is the one in which they are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sign {
    /// Ordinary code often does this too.
    Weak,
    /// Code where none belongs, which does nothing else unusual.
    Place,
    Medium,
    /// Not what the makers of the software published.
    Official,
    /// Ordinary code hardly ever does this.
    Strong,
}

impl Sign {
    /// The sign that a rule stands for, unless its description says in brackets, at
    /// the end, that ordinary code matches too. So what people read and how much it
    /// counts always agree.
    pub fn of_rule(comment: &[u8], otherwise: Self) -> Self {
        let comment = String::from_utf8_lossy(comment);
        let note = comment.strip_suffix(')').and_then(|c| c.rsplit_once('(')).map_or("", |(_, note)| note);
        let says = |words: &[&str]| words.iter().any(|w| note.contains(w));
        if says(&["harmless", "chance", "do this too", "does this too"]) {
            Self::Weak
        } else if says(&["mistake"]) {
            Self::Medium
        } else {
            otherwise
        }
    }

    /// For the kinds of result in `flow.rs`.
    pub fn of_input(kind: &str) -> Self {
        match kind {
            "shell-part" | "method" => Self::Weak,
            "class" | "variable" | "include" => Self::Medium,
            _ => Self::Strong,
        }
    }
}

/// This many different signs are hardly ever chance, however weak each one is.
const MANY: usize = 4;

/// Puts the strongest findings first, and rates the file. Repeated ones count once.
/// Returns `None` if nothing was found.
pub fn rate(matches: &mut [Match], place: &Place) -> Option<Severity> {
    matches.sort_by_key(|m| std::cmp::Reverse(m.sign)); // keeps the order of equal ones
    let mut seen = std::collections::HashSet::new();
    let different: Vec<_> = matches.iter().filter(|m| seen.insert(&m.comment)).map(|m| m.sign).collect();
    let best = *different.first()?;
    let count = |sign| different.iter().filter(|&&s| s == sign).count();

    // One long piece of encoded data can match many rules by chance, so those count once.
    let by_chance = |m: &&Match| m.comment.ends_with(b"chance)");
    let comments = matches.iter().filter(|m| m.sign != Sign::Place);
    let (chance, others): (Vec<_>, Vec<_>) = comments.partition(by_chance);
    let others: std::collections::HashSet<_> = others.iter().map(|m| &m.comment).collect();
    let many = others.len() + usize::from(!chance.is_empty()) >= MANY;

    let code = match (count(Sign::Strong), count(Sign::Medium), count(Sign::Weak)) {
        (1.., ..) => 4,
        _ if many => 4,
        (0, 1, 0) => 2,
        (0, 1.., _) => 3,
        (0, 0, weak) => [0, 1, 2, 2, 3][weak.min(4)], // four or more only by chance
    };
    let official = if count(Sign::Official) > 0 { 3 } else { 0 };
    let severity = match code + official + place.points() {
        4.. => Severity::High,
        2.. => Severity::Medium,
        _ => Severity::Low,
    };

    if let Some(why) = place.why()
        && best != Sign::Place
        && let Some(first) = matches.first_mut()
        && !String::from_utf8_lossy(&first.comment).contains(why)
    {
        first.comment.extend_from_slice(format!("; {why}").as_bytes());
    }
    Some(severity)
}

/// The reasons for one file, in one line.
pub fn summary(matches: &[Match]) -> Vec<u8> {
    let mut seen = std::collections::HashSet::new();
    let mut different = matches.iter().filter(|m| seen.insert(&m.comment)).peekable();
    let mut text = different.next().map(|m| m.comment.clone()).unwrap_or_default();
    if let Some(next) = different.next_if(|m| m.sign > Sign::Weak) {
        text.extend_from_slice(b"; also: ");
        text.extend_from_slice(next.comment.strip_prefix(b"# ").unwrap_or(&next.comment));
    }
    match different.count() {
        0 => {}
        1 => text.extend_from_slice(b"; and 1 more sign"),
        n => text.extend_from_slice(format!("; and {n} more signs").as_bytes()),
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rated(signs: &[Sign]) -> Option<Severity> {
        let matches = signs.iter().enumerate();
        let mut matches: Vec<_> = matches
            .map(|(i, &sign)| Match { pattern: vec![], comment: format!("# {i}").into(), line: 1, sign })
            .collect();
        rate(&mut matches, &Place::default())
    }

    #[test]
    fn signs_add_up() {
        use Severity::{High, Low};
        use Sign::{Official, Strong, Weak};
        const UNSURE: Option<Severity> = Some(Severity::Medium);
        for (signs, want) in [
            (&[][..], None),
            (&[Weak], Some(Low)),
            (&[Weak, Weak], UNSURE),
            (&[Weak; 3], UNSURE),
            (&[Weak; 4], Some(High)),
            (&[Sign::Medium, Weak, Weak, Weak], Some(High)),
            (&[Sign::Medium], UNSURE),
            (&[Sign::Medium, Sign::Medium, Weak], UNSURE),
            (&[Strong], Some(High)),
            (&[Official], UNSURE),
            (&[Official, Weak], Some(High)),
        ] {
            assert_eq!(rated(signs), want, "{signs:?}");
        }
    }

    #[test]
    fn chance_counts_once() {
        let found = |i: usize| Match {
            pattern: vec![],
            comment: format!("# Text {i} hidden (a short match can be chance)").into(),
            line: 1,
            sign: Sign::Weak,
        };
        let mut matches: Vec<_> = (0..9).map(found).collect();
        assert_eq!(rate(&mut matches, &Place::default()), Some(Severity::Medium));
    }

    #[test]
    fn repeats_count_once_and_the_best_comes_first() {
        let found = |comment: &str, sign| Match { pattern: vec![], comment: comment.into(), line: 1, sign };
        let mut matches =
            vec![found("# a", Sign::Weak), found("# a", Sign::Weak), found("# b", Sign::Weak), found("# c", Sign::Medium)];
        assert_eq!(rate(&mut matches[..2], &Place::default()), Some(Severity::Low));
        assert_eq!(rate(&mut matches, &Place::default()), Some(Severity::Medium));
        assert_eq!(summary(&matches), b"# c; and 2 more signs");
        matches[1].sign = Sign::Official;
        assert_eq!(summary(&matches), b"# c; also: a; and 1 more sign");
    }

    #[test]
    fn descriptions_say_how_strong_a_rule_is() {
        for (comment, want) in [
            ("# Runs code (template software does this too)", Sign::Weak),
            ("# Text (often harmless: images, keys)", Sign::Weak),
            ("# Includes a file (can be a mistake in ordinary code)", Sign::Medium),
            ("# Chat channel (IRC bot)", Sign::Strong),
            ("# Runs code", Sign::Strong),
        ] {
            assert_eq!(Sign::of_rule(comment.as_bytes(), Sign::Strong), want, "{comment}");
        }
    }
}
