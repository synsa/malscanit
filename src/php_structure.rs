//! Finds suspicious PHP constructs: eval, `$f()`, create_function, assert and
//! preg_replace /e. Works on tokens, so comments, strings and inline HTML never
//! match. This is not a full parser; it covers what `--ast` did upstream.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub kind: &'static str,
    pub detail: Vec<u8>,
    pub offset: usize,
}

/// Limits for one file, so a hostile one cannot exhaust memory or time.
pub(crate) const MAX_TOKENS: usize = 4_000_000;
pub(crate) const MAX_HITS: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Name,
    Variable,
    /// A constant string; the token text is its contents, without quotes.
    Str,
    /// An interpolated string, heredoc or backtick command.
    Template,
    Number,
    Symbol,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Token<'a> {
    pub kind: Kind,
    pub text: &'a [u8],
    pub offset: usize,
}

pub(crate) fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

pub(crate) fn name_char(b: u8) -> bool {
    name_start(b) || b.is_ascii_digit()
}

pub(crate) struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    tokens: Vec<Token<'a>>,
}

impl<'a> Lexer<'a> {
    pub(crate) fn tokenize(src: &'a [u8]) -> Vec<Token<'a>> {
        let mut lexer = Lexer { src, pos: 0, tokens: Vec::new() };
        while lexer.skip_html() && lexer.lex_php() {}
        lexer.tokens
    }

    /// The byte at `i`, or 0 past the end.
    fn at(&self, i: usize) -> u8 {
        self.src.get(i).copied().unwrap_or(0)
    }

    fn rest(&self, i: usize) -> &'a [u8] {
        self.src.get(i..).unwrap_or(&[])
    }

    fn starts(&self, s: &[u8]) -> bool {
        self.rest(self.pos).starts_with(s)
    }

    /// Offset of `needle` at or after `from`.
    fn find(&self, needle: &[u8; 2], from: usize) -> Option<usize> {
        self.rest(from).windows(2).position(|w| w == needle).map(|i| from + i)
    }

    /// Moves to `end` and records the bytes passed as a token.
    fn push(&mut self, kind: Kind, end: usize) {
        self.tokens.push(Token { kind, text: &self.src[self.pos..end], offset: self.pos });
        self.pos = end;
    }

    fn end_of_name(&self, mut i: usize) -> usize {
        while name_char(self.at(i)) {
            i += 1;
        }
        i
    }

    /// Moves past the next PHP open tag; false at end of input.
    fn skip_html(&mut self) -> bool {
        while let Some(i) = self.find(b"<?", self.pos) {
            let tag = self.rest(i);
            let is = |s: &[u8]| tag.get(..s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s));
            if is(b"<?xml") {
                self.pos = i + 5;
                continue;
            }
            self.pos = i + if is(b"<?php") { 5 } else if is(b"<?=") { 3 } else { 2 };
            return true;
        }
        false
    }

    /// Offset just past the string opening at `i`. With `nested`, skips over
    /// `"{$a["key"]}"`; only one level, so hostile input cannot force recursion.
    fn end_of_string(&self, mut i: usize, nested: bool) -> usize {
        let quote = self.at(i);
        i += 1;
        while i < self.src.len() {
            match self.src[i] {
                b'\\' => i += 2,
                b if b == quote => return i + 1,
                b'{' if nested && quote != b'\'' && self.at(i + 1) == b'$' => i = self.end_of_braces(i),
                _ => i += 1,
            }
        }
        self.src.len()
    }

    fn end_of_braces(&self, mut i: usize) -> usize {
        let mut depth = 0usize;
        while i < self.src.len() {
            match self.src[i] {
                b'\'' | b'"' => {
                    i = self.end_of_string(i, false);
                    continue;
                }
                b'{' => depth += 1,
                b'}' if depth <= 1 => return i + 1,
                b'}' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        self.src.len()
    }

    fn skip_blanks(&self, mut i: usize) -> usize {
        while matches!(self.at(i), b' ' | b'\t') {
            i += 1;
        }
        i
    }

    /// Offset just past the heredoc or nowdoc at the cursor, if there is one.
    fn end_of_heredoc(&self) -> Option<usize> {
        let mut i = self.skip_blanks(self.pos + 3);
        let quote = Some(self.at(i)).filter(|b| matches!(b, b'\'' | b'"'));
        i += usize::from(quote.is_some());
        if !name_start(self.at(i)) {
            return None;
        }
        let label_end = self.end_of_name(i);
        let label = &self.src[i..label_end];
        if quote.is_some_and(|q| self.at(label_end) != q) {
            return None;
        }
        // The closing label comes first on its line, after any indentation.
        i = label_end;
        while let Some(newline) = self.rest(i).iter().position(|&b| b == b'\n') {
            i = self.skip_blanks(i + newline + 1);
            if self.rest(i).starts_with(label) && !name_char(self.at(i + label.len())) {
                return Some(i + label.len());
            }
        }
        Some(self.src.len())
    }

    /// Lexes until `?>` (true) or the end of the code (false).
    fn lex_php(&mut self) -> bool {
        while self.pos < self.src.len() && self.tokens.len() < MAX_TOKENS {
            let start = self.pos;
            let next = self.at(start + 1);
            match self.src[start] {
                b' ' | b'\t'..=b'\r' => self.pos += 1,
                b'?' if next == b'>' => {
                    self.push(Kind::Symbol, start + 2);
                    return true;
                }
                b'/' if next == b'*' => {
                    self.pos = self.find(b"*/", start + 2).map_or(self.src.len(), |i| i + 2);
                }
                b'/' if next == b'/' => self.skip_line_comment(),
                b'#' if next != b'[' => self.skip_line_comment(),
                b'\'' | b'"' | b'`' => {
                    let quote = self.src[start];
                    let end = self.end_of_string(start, true);
                    let text = self.src.get(start + 1..end - 1).unwrap_or(&[]);
                    let constant = quote == b'\'' || (quote == b'"' && !text.contains(&b'$'));
                    let kind = if constant { Kind::Str } else { Kind::Template };
                    self.tokens.push(Token { kind, text, offset: start });
                    self.pos = end;
                }
                b'$' if name_start(next) => self.push(Kind::Variable, self.end_of_name(start + 1)),
                b if name_start(b) || (b == b'\\' && name_start(next)) => {
                    let mut end = self.end_of_name(start + 1);
                    while self.at(end) == b'\\' && name_start(self.at(end + 1)) {
                        end = self.end_of_name(end + 1);
                    }
                    self.push(Kind::Name, end);
                    if self.src[start..end].eq_ignore_ascii_case(b"__halt_compiler") {
                        return false;
                    }
                }
                b if b.is_ascii_digit() => self.push(Kind::Number, self.end_of_name(start)),
                _ => {
                    if self.starts(b"<<<")
                        && let Some(end) = self.end_of_heredoc()
                    {
                        self.push(Kind::Template, end);
                        continue;
                    }
                    let len = if self.starts(b"?->") {
                        3
                    } else if self.starts(b"->") || self.starts(b"::") {
                        2
                    } else {
                        1
                    };
                    self.push(Kind::Symbol, start + len);
                }
            }
        }
        false
    }

    fn skip_line_comment(&mut self) {
        while self.pos < self.src.len() && !matches!(self.src[self.pos], b'\n' | b'\r') && !self.starts(b"?>") {
            self.pos += 1;
        }
    }
}

pub(crate) fn has_e_modifier(regex: &[u8]) -> bool {
    let regex = regex.trim_ascii_start();
    let Some((&open, body)) = regex.split_first() else { return false };
    let close = match open {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        other => other,
    };
    body.iter().rposition(|&b| b == close).is_some_and(|end| body[end + 1..].contains(&b'e'))
}

struct Tokens<'a>(Vec<Token<'a>>);

impl Tokens<'_> {
    fn symbol(&self, i: usize, s: &str) -> bool {
        self.0.get(i).is_some_and(|t| t.kind == Kind::Symbol && t.text == s.as_bytes())
    }

    /// True unless the name at `i` is a method, a declaration or a class.
    fn is_plain_call(&self, i: usize) -> bool {
        let Some(mut prev) = i.checked_sub(1) else { return true };
        if ["->", "?->", "::"].iter().any(|s| self.symbol(prev, s)) {
            return false;
        }
        if self.symbol(prev, "&") && prev > 0 {
            prev -= 1;
        }
        let word = self.0[prev];
        !(word.kind == Kind::Name
            && (word.text.eq_ignore_ascii_case(b"function") || word.text.eq_ignore_ascii_case(b"new")))
    }

    /// Checks a call to the named function at `i`, whose arguments start at `i + 2`.
    fn check_named_call(&self, i: usize) -> Option<(&'static str, &'static str)> {
        let name = self.0[i].text;
        let name = name.strip_prefix(b"\\").unwrap_or(name).to_ascii_lowercase();
        let arg = self.0.get(i + 2)?;
        let ends = |s| self.symbol(i + 3, s);
        match &name[..] {
            b"eval" => {
                let empty = arg.kind == Kind::Str && arg.text.is_empty() && ends(")");
                (!empty).then_some(("dynamic-eval", "eval() call — code execution from string"))
            }
            b"create_function" => {
                Some(("create_function", "create_function() — deprecated runtime code compilation"))
            }
            b"assert" => {
                let none = self.symbol(i + 2, ")");
                let constant = arg.kind == Kind::Name && (ends(")") || ends(","));
                (!none && !constant)
                    .then_some(("assert-exec", "assert() with dynamic argument — evaluates as code in PHP < 8"))
            }
            b"preg_replace" => (arg.kind == Kind::Str && ends(",") && has_e_modifier(arg.text))
                .then_some(("preg_replace-e", "preg_replace() with /e modifier — arbitrary code execution via regex")),
            _ => None,
        }
    }
}

/// Returns the hits, and whether the whole file was checked.
pub fn find_suspicious(php: &[u8]) -> (Vec<Hit>, bool) {
    let tokens = Tokens(Lexer::tokenize(php));
    let mut hits = Vec::new();
    // For each open brace: the offset of its `$` if it is a `${...}` variable.
    let mut braces: Vec<Option<usize>> = Vec::new();

    for (i, token) in tokens.0.iter().enumerate() {
        if hits.len() == MAX_HITS {
            return (hits, false);
        }
        let called = tokens.symbol(i + 1, "(");
        match token.kind {
            Kind::Symbol if token.text == b"{" => {
                let dollar = i.checked_sub(1).filter(|&p| tokens.symbol(p, "$") && tokens.is_plain_call(p));
                braces.push(dollar.map(|p| tokens.0[p].offset));
            }
            Kind::Symbol if token.text == b"}" => {
                if let Some(Some(offset)) = braces.pop()
                    && called
                {
                    let detail = "Dynamic function call via variable ${...}(...)".into();
                    hits.push(Hit { kind: "dynamic-call", detail, offset });
                }
            }
            Kind::Variable if called => {
                let mut head = i; // for $$f(...), look before the extra dollars
                while head > 0 && tokens.symbol(head - 1, "$") {
                    head -= 1;
                }
                if tokens.is_plain_call(head) {
                    let detail = [b"Dynamic function call via variable ", token.text, b"(...)"].concat();
                    hits.push(Hit { kind: "dynamic-call", detail, offset: token.offset });
                }
            }
            Kind::Name if called && tokens.is_plain_call(i) => {
                if let Some((kind, detail)) = tokens.check_named_call(i) {
                    hits.push(Hit { kind, detail: detail.into(), offset: token.offset });
                }
            }
            _ => {}
        }
    }
    (hits, tokens.0.len() < MAX_TOKENS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(code: &str) -> Vec<&'static str> {
        find_suspicious(format!("<?php {code}").as_bytes()).0.iter().map(|h| h.kind).collect()
    }

    #[test]
    fn flags_suspicious_calls() {
        for (code, kind) in [
            ("eval($x);", "dynamic-eval"),
            ("EVAL /* c */ ('a');", "dynamic-eval"),
            ("$f($x);", "dynamic-call"),
            ("$$f($x);", "dynamic-call"),
            ("${'f'}($x);", "dynamic-call"),
            ("\\create_function('', $x);", "create_function"),
            ("assert($_POST['x']);", "assert-exec"),
            ("preg_replace('/x/e', $a, $b);", "preg_replace-e"),
            ("preg_replace('#x#ie', $a, $b);", "preg_replace-e"),
            ("$a = \"{$b[\"k\"]}\"; eval($x);", "dynamic-eval"),
            ("$a = <<<EOT\neval($x)\n  EOT; eval($x);", "dynamic-eval"),
            ("?> eval($x) <?php eval($y);", "dynamic-eval"),
            ("// x ?> <?= eval($y);", "dynamic-eval"),
        ] {
            assert_eq!(kinds(code), [kind], "{code}");
        }
    }

    #[test]
    fn ignores_harmless_code() {
        for code in [
            "eval('');",
            "// eval($x)\n# eval($x)\n/* eval($x) */ $s = 'eval($x)'; $t = \"eval(1)\";",
            "$o->$m(); A::$m(); new $c(); $o->eval(1); function eval() {} $o?->$m();",
            "assert(true); assert();",
            "preg_replace('/e/i', $a, $b);",
        ] {
            assert!(kinds(code).is_empty(), "{code}");
        }
    }

    #[test]
    fn large_files_hit_limits() {
        let (hits, complete) = find_suspicious(format!("<?php {}", "$f(".repeat(MAX_HITS + 1)).as_bytes());
        assert_eq!((hits.len(), complete), (MAX_HITS, false));
        let (hits, complete) = find_suspicious(format!("<?php {}", "(".repeat(MAX_TOKENS)).as_bytes());
        assert_eq!((hits.len(), complete), (0, false));
        assert!(find_suspicious(b"<?php $f();").1);
    }

    /// Every truncation and many random mixes of awkward fragments must be
    /// handled without panicking.
    #[test]
    fn survives_malformed_input() {
        let parts = [
            "'", "\"", "{$", "${", "}", "<<<A\n", "<<<'A'", "\nA", "/*", "*/", "//", "#", "#[", "$", "\\", "eval(",
            "assert(", "preg_replace('", "/e'", ",", ")", "?>", "<?", "<?php", "<?xml", "?->", "::", "&", "a", "\u{e9}",
            "0x", "`", "new ", "function ", "__halt_compiler",
        ];
        let mut seed = 1u64;
        for _ in 0..50_000 {
            let mut code = String::from("<?php ");
            for _ in 0..12 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                code.push_str(parts[(seed >> 33) as usize % parts.len()]);
            }
            let bytes = code.as_bytes();
            find_suspicious(bytes);
            find_suspicious(&bytes[..bytes.len() - 1]);
        }
    }
}
