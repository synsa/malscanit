//! Follows visitor input through PHP code: finds places where what a visitor
//! sends is run, included, called or written to a file they choose, even after
//! passing through variables, properties and functions in the same file.
//!
//! The code is only read, never run. This is an approximation made for finding
//! malware, not bugs: input that only fills in part of an include path, or that is
//! checked against a list first, is ordinary (if sometimes careless) code.

use std::collections::{HashMap, HashSet};
use std::ops::{BitOr, BitOrAssign};

use crate::php_structure::{Hit, Kind, Lexer, MAX_HITS, MAX_TOKENS, Token, has_e_modifier, name_char, name_start};

/// Tokens looked at before giving up on a file made to waste time.
const MAX_STEPS: usize = 100_000_000;
/// Passes over the file, so input can be followed through calls to functions
/// that are defined later, or that call each other.
const PASSES: usize = 4;

/// How a value depends on the visitor. Bit 0 of each field is the request. The
/// others are the parameters of the function being read, used to summarize it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Taint {
    /// The visitor chooses the whole value, or at least how it starts.
    whole: u32,
    /// The visitor chooses something after a fixed start.
    part: u32,
    /// The code checked the value, for example against a list.
    checked: u32,
    /// The visitor chooses it, but some characters were removed, or ordinary code
    /// also uses it all the time. Counts only where it is run.
    weak: u32,
}

const REQUEST: u32 = 1;
const CLEAN: Taint = Taint { whole: 0, part: 0, checked: 0, weak: 0 };
const INPUT: Taint = Taint { whole: REQUEST, ..CLEAN };
const WEAK_INPUT: Taint = Taint { weak: REQUEST, ..CLEAN };

impl Taint {
    fn any(self) -> u32 {
        self.whole | self.part | self.checked | self.weak
    }

    /// The visitor chooses what is run, even if not every character of it.
    fn chosen(self) -> u32 {
        self.whole | self.weak
    }

    fn map(self, f: impl Fn(u32) -> u32) -> Self {
        Self { whole: f(self.whole), part: f(self.part), checked: f(self.checked), weak: f(self.weak) }
    }

    fn unchecked(self) -> u32 {
        self.whole | self.part
    }

    fn after_fixed_start(self) -> Self {
        Self { whole: 0, part: self.whole | self.part, checked: self.checked | self.weak, weak: 0 }
    }

    fn after_filter(self) -> Self {
        Self { whole: 0, part: 0, checked: self.checked | self.part, weak: self.weak | self.whole }
    }

    fn after_check(self) -> Self {
        Self { checked: self.any(), ..CLEAN }
    }
}

impl BitOr for Taint {
    type Output = Self;
    fn bitor(self, o: Self) -> Self {
        Self {
            whole: self.whole | o.whole,
            part: self.part | o.part,
            checked: self.checked | o.checked,
            weak: self.weak | o.weak,
        }
    }
}

impl BitOrAssign for Taint {
    fn bitor_assign(&mut self, o: Self) {
        *self = *self | o;
    }
}

/// What is known about a function defined in the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Function {
    returns: Taint,
    returns_php_file: bool,
    /// Parameters that reach something dangerous, by how much control it takes.
    any: u32,
    whole: u32,
    /// Files written: what chooses the name, and what chooses the contents. Both
    /// have to be the visitor.
    writes: Vec<(u32, u32)>,
    /// Properties set from parameters.
    stores: Vec<(Vec<u8>, Taint)>,
}

/// Most files written, or properties set, remembered for one function.
const MAX_REMEMBERED: usize = 32;

#[derive(Default)]
struct Scope {
    variables: HashMap<Vec<u8>, Taint>,
    /// Variables whose text is known, so that `$f = 'sys' . 'tem'` hides nothing.
    texts: HashMap<Vec<u8>, Vec<u8>>,
    /// Variables that hold the name of a PHP file.
    php_files: HashSet<Vec<u8>>,
    /// After `extract($_REQUEST)`, the visitor sets every variable not set here.
    visitor_sets_the_rest: bool,
    /// Variables taken from a list, as in `foreach ($_POST as $name => $value)`.
    from_lists: HashSet<Vec<u8>>,
    function: Option<Vec<u8>>,
    /// Index of the token that closes it.
    end: usize,
}

/// Results that say something about a value, but do not contain it.
const NOT_THE_VALUE: &[&str] = &[
    "isset",
    "empty",
    "count",
    "sizeof",
    "strlen",
    "mb_strlen",
    "intval",
    "floatval",
    "doubleval",
    "boolval",
    "abs",
    "round",
    "floor",
    "ceil",
    "number_format",
    "max",
    "min",
    "md5",
    "sha1",
    "crc32",
    "hash",
    "hash_hmac",
    "hash_equals",
    "md5_file",
    "sha1_file",
    "password_hash",
    "password_verify",
    "in_array",
    "array_key_exists",
    "key_exists",
    "array_search",
    "strpos",
    "stripos",
    "strrpos",
    "str_contains",
    "str_starts_with",
    "str_ends_with",
    "strcmp",
    "strcasecmp",
    "strncmp",
    "strncasecmp",
    "strnatcmp",
    "version_compare",
    "preg_match",
    "preg_match_all",
    "file_exists",
    "is_file",
    "is_dir",
    "is_readable",
    "is_writable",
    "filesize",
    "filemtime",
    "function_exists",
    "method_exists",
    "class_exists",
    "property_exists",
    "is_callable",
    "is_array",
    "is_string",
    "is_numeric",
    "is_int",
    "is_null",
    "is_object",
    "is_bool",
    "checkdate",
    "strtotime",
    "mktime",
    "time",
    "date",
    "gmdate",
    "ord",
    "defined",
    "unlink",
    "mkdir",
    "mail",
    "header",
    "setcookie",
    "escapeshellarg",
    "escapeshellcmd",
    "var_export",
    "wp_verify_nonce",
    "current_user_can",
    "sanitize_key",
    "absint",
    "file_put_contents",
    "fwrite",
    "fputs",
    "fclose",
    "error_log",
    "move_uploaded_file",
    "copy",
    "fsockopen",
    "pfsockopen",
    "stream_socket_client",
    "curl_init",
    "mysql_query",
    "mysqli_query",
    "wp_unique_filename",
];

/// Functions that test a value. Afterwards, treat the value as checked.
const CHECKS: &[&str] = &[
    "in_array", "array_key_exists", "key_exists", "array_search", "preg_match", "ctype_alnum", "ctype_alpha",
    "ctype_digit", "ctype_xdigit", "is_numeric", "file_exists", "is_file", "is_readable", "hash_equals",
    "wp_verify_nonce", "realpath", "str_starts_with", "is_dir", "validate_file",
];

/// Functions that test only that something can be called, which a backdoor does too.
const EXISTS: &[&str] = &["method_exists", "function_exists", "class_exists", "is_callable"];

const SHELL: &[&str] = &["system", "exec", "passthru", "shell_exec", "popen", "proc_open", "pcntl_exec"];

/// Functions that call another, and which argument names it.
const CALLBACKS: &[(&str, usize)] = &[
    ("call_user_func", 0),
    ("call_user_func_array", 0),
    ("forward_static_call", 0),
    ("forward_static_call_array", 0),
    ("register_shutdown_function", 0),
    ("register_tick_function", 0),
    ("array_map", 0),
    ("ob_start", 0),
    ("header_register_callback", 0),
    ("set_error_handler", 0),
    ("set_exception_handler", 0),
    ("spl_autoload_register", 0),
    ("array_filter", 1),
    ("array_walk", 1),
    ("array_walk_recursive", 1),
    ("array_reduce", 1),
    ("usort", 1),
    ("uasort", 1),
    ("uksort", 1),
    ("iterator_apply", 1),
    ("preg_replace_callback", 1),
];

/// Endings of files that a web server does not run.
const DATA_FILES: &[&str] = &[
    ".txt", ".log", ".csv", ".json", ".xml", ".sql", ".css", ".js", ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip", ".gz",
];

/// Text without which a file cannot hold a source known to this module.
const SOURCES: &[&str] = &[
    "_GET",
    "_POST",
    "_REQUEST",
    "_COOKIE",
    "HTTP_",
    "QUERY_STRING",
    "php://input",
    "getallheaders",
    "apache_request_headers",
    "filter_input",
    // The name of a source may be put together, as in `${'_G' . 'ET'}`.
    "${",
];

fn lower(name: &[u8]) -> Vec<u8> {
    name.strip_prefix(b"\\").unwrap_or(name).to_ascii_lowercase()
}

fn is_one_of(name: &[u8], list: &[&str]) -> bool {
    list.iter().any(|n| n.as_bytes() == name)
}

fn is_request_variable(name: &[u8]) -> bool {
    is_one_of(
        name,
        &["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$HTTP_RAW_POST_DATA", "$HTTP_GET_VARS", "$HTTP_POST_VARS"],
    )
}

/// What the visitor sets in `$_SERVER`.
fn server_value(key: &[u8]) -> Taint {
    if is_one_of(key, &["HTTP_HOST", "HTTP_USER_AGENT", "HTTP_REFERER", "HTTP_ACCEPT_LANGUAGE"]) {
        WEAK_INPUT
    } else if key == b"QUERY_STRING" || key.starts_with(b"HTTP_") {
        INPUT
    } else {
        CLEAN
    }
}

/// Longest text worked out from code, and how deep to look for it.
const MAX_TEXT: usize = 4096;
const MAX_DEPTH: usize = 12;
/// Lists inside lists that are told apart.
const MAX_LEVELS: usize = 4;
/// Closures inside closures that are still given the variables around them.
const MAX_NESTED: usize = 32;

/// The contents of a double-quoted string, with its escapes replaced.
fn unescape(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' || i + 1 == text.len() {
            out.push(text[i]);
            i += 1;
            continue;
        }
        let rest = &text[i + 1..];
        let (digits, base, skip) = if rest[0] == b'x' { (2, 16, 1) } else { (3, 8, 0) };
        let len = rest[skip..].iter().take(digits).take_while(|b| (**b as char).is_digit(base)).count();
        if len > 0 {
            let value =
                rest[skip..skip + len].iter().fold(0, |n, &b| n * base + (b as char).to_digit(base).unwrap_or(0));
            out.push(value as u8);
            i += 1 + skip + len;
        } else {
            out.extend_from_slice(&text[i..i + 2]);
            i += 2;
        }
    }
    out
}

fn decode_base64(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for &b in text {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        bits = (bits << 6 | u32::from(value)) & 0xff_ffff;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

fn number(text: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?.trim().to_ascii_lowercase();
    if let Some(hex) = text.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16).ok();
    }
    if text.len() > 1 && text.starts_with('0') {
        return i64::from_str_radix(&text, 8).ok();
    }
    text.parse().ok()
}

fn replace_all(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() && out.len() <= MAX_TEXT {
        if !from.is_empty() && text[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

/// The result of a PHP text function whose arguments are known.
fn call_text_function(name: &[u8], args: &[Vec<u8>]) -> Option<Vec<u8>> {
    Some(match (name, args) {
        (b"str_replace" | b"str_ireplace", [from, to, text]) => replace_all(text, from, to),
        (b"strrev", [text]) => text.iter().rev().copied().collect(),
        (b"strtolower", [text]) => text.to_ascii_lowercase(),
        (b"strtoupper", [text]) => text.to_ascii_uppercase(),
        (b"trim" | b"ltrim" | b"rtrim", [text]) => text.trim_ascii().to_vec(),
        (b"base64_decode", [text, ..]) => decode_base64(text),
        (b"chr", [n]) => vec![number(n)?.rem_euclid(256) as u8],
        (b"hex2bin", [text]) | (b"pack", [_, text]) if name == b"hex2bin" || args[0].eq_ignore_ascii_case(b"H*") => {
            text.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect::<Option<_>>()?
        }
        (b"str_rot13", [text]) => text
            .iter()
            .map(|&b| match b {
                b'a'..=b'z' => (b - b'a' + 13) % 26 + b'a',
                b'A'..=b'Z' => (b - b'A' + 13) % 26 + b'A',
                _ => b,
            })
            .collect(),
        (b"substr", [text, range @ ..]) if matches!(range.len(), 1 | 2) => {
            let size = text.len() as i64;
            let place = |n: i64| {
                if n < 0 { (size + n).max(0) } else { n.min(size) }
            };
            let start = place(number_with_sign(&range[0])?);
            let end = match range.get(1) {
                Some(n) => match number_with_sign(n)? {
                    n if n < 0 => size + n,
                    n => start.saturating_add(n).min(size),
                },
                None => size,
            };
            text[start as usize..end.max(start) as usize].to_vec()
        }
        _ => return None,
    })
}

fn number_with_sign(text: &[u8]) -> Option<i64> {
    match text.strip_prefix(b"-") {
        Some(rest) => number(rest).map(|n| -n),
        None => number(text),
    }
}

/// True for a pattern such as `/[^a-z0-9]/i`, which removes all but a few characters.
fn keeps_only_some_characters(pattern: &[u8]) -> bool {
    let body = pattern.trim_ascii_start().get(1..).unwrap_or(&[]);
    body.starts_with(b"[^") || body.starts_with(b"([^") || body.starts_with(b"\\W") || body.starts_with(b"\\D")
}

/// The name under which everything put into a list is remembered.
fn any_entry(list: &[u8]) -> Vec<u8> {
    [list, b"[*"].concat()
}

/// The name of a closure written at token `at`. Not a name that PHP allows.
fn closure_name(at: usize) -> Vec<u8> {
    format!("{{{at}}}").into_bytes()
}

struct Flow<'a> {
    src: &'a [u8],
    tokens: Vec<Token<'a>>,
    /// For each open bracket, the index of its partner.
    partner: Vec<usize>,
    functions: HashMap<Vec<u8>, Function>,
    /// Properties, by name. One file rarely reuses a name for something else.
    properties: HashMap<Vec<u8>, Taint>,
    /// Variables outside functions, as the last pass left them.
    globals: HashMap<Vec<u8>, Taint>,
    scopes: Vec<Scope>,
    hits: Vec<Hit>,
    steps: usize,
    strict: bool,
}

/// Returns the hits, and whether the whole file was checked. With `strict`, also
/// reports input that only fills in part of a shell command. That is more often a
/// security hole in ordinary code than malware.
pub fn find_input_flows(php: &[u8], strict: bool) -> (Vec<Hit>, bool) {
    if !SOURCES.iter().any(|s| memchr_contains(php, s.as_bytes())) {
        return (vec![], true);
    }
    let tokens = Lexer::tokenize(php);
    let complete = tokens.len() < MAX_TOKENS;
    let partner = match_brackets(&tokens);
    let mut flow = Flow {
        src: php,
        tokens,
        partner,
        functions: HashMap::new(),
        properties: HashMap::new(),
        globals: HashMap::new(),
        scopes: vec![],
        hits: vec![],
        steps: 0,
        strict,
    };
    for _ in 0..PASSES {
        let before = (flow.functions.clone(), flow.properties.clone(), flow.globals.clone());
        flow.hits.clear();
        flow.read_file();
        flow.globals = std::mem::take(&mut flow.scopes[0].variables);
        if (&flow.functions, &flow.properties, &flow.globals) == (&before.0, &before.1, &before.2) {
            break;
        }
    }
    let complete = complete && flow.steps < MAX_STEPS && flow.hits.len() < MAX_HITS;
    (flow.hits, complete)
}

fn memchr_contains(text: &[u8], needle: &[u8]) -> bool {
    aho_corasick::AhoCorasick::new([needle]).is_ok_and(|a| a.is_match(text))
}

fn match_brackets(tokens: &[Token]) -> Vec<usize> {
    let mut partner = vec![usize::MAX; tokens.len()];
    let mut open: Vec<usize> = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.kind != Kind::Symbol {
            continue;
        }
        match t.text {
            b"(" | b"[" | b"{" => open.push(i),
            b")" | b"]" | b"}" => {
                if let Some(start) = open.pop() {
                    partner[start] = i;
                }
            }
            _ => {}
        }
    }
    for start in open {
        partner[start] = tokens.len(); // never closed
    }
    partner
}

impl<'a> Flow<'a> {
    fn symbol(&self, i: usize, s: &str) -> bool {
        self.tokens.get(i).is_some_and(|t| t.kind == Kind::Symbol && t.text == s.as_bytes())
    }

    fn word(&self, i: usize, s: &str) -> bool {
        self.tokens.get(i).is_some_and(|t| t.kind == Kind::Name && t.text.eq_ignore_ascii_case(s.as_bytes()))
    }

    fn kind(&self, i: usize) -> Option<Kind> {
        self.tokens.get(i).map(|t| t.kind)
    }

    /// True if symbols `i` and `i + 1` are written together, as in `==`.
    fn touching(&self, i: usize) -> bool {
        matches!((self.tokens.get(i), self.tokens.get(i + 1)), (Some(a), Some(b)) if a.offset + a.text.len() == b.offset)
    }

    /// Index after the bracket group at `i`, or `i` if there is none.
    fn after_group(&self, i: usize, open: &str) -> usize {
        if self.symbol(i, open) { self.partner[i].saturating_add(1).min(self.tokens.len()) } else { i }
    }

    fn scope(&mut self) -> &mut Scope {
        self.scopes.last_mut().expect("the file's own scope is never removed")
    }

    /// The end of the expression starting at `i`: a `;`, `,` or closing bracket.
    fn end_of_expression(&mut self, mut i: usize) -> usize {
        while i < self.tokens.len() && self.steps < MAX_STEPS {
            self.steps += 1;
            let t = self.tokens[i];
            if t.kind == Kind::Symbol {
                match t.text {
                    b"(" | b"[" | b"{" => {
                        i = self.partner[i].saturating_add(1);
                        continue;
                    }
                    b";" | b"," | b")" | b"]" | b"}" | b"?>" => return i,
                    _ => {}
                }
            }
            i += 1;
        }
        i.min(self.tokens.len())
    }

    fn end_of_statement(&mut self, mut i: usize) -> usize {
        while i < self.tokens.len() && !self.symbol(i, ";") {
            self.steps += 1;
            i += 1;
        }
        i
    }

    /// The ranges of the arguments in the brackets that open at `open`.
    fn arguments(&mut self, open: usize) -> Vec<(usize, usize)> {
        let close = self.partner[open].min(self.tokens.len());
        let mut args = Vec::new();
        let mut i = open + 1;
        while i < close && self.steps < MAX_STEPS {
            let end = self.end_of_expression(i).clamp(i, close);
            args.push((i, end));
            i = end + 1;
        }
        args
    }

    /// The name under which a variable at `i` is remembered, and the index after it.
    /// `$_GET['p']` gets its own name, so that it can be marked as checked, and so
    /// that one entry of a list says nothing about the others.
    fn variable_key(&self, i: usize) -> (Vec<u8>, usize) {
        let mut key = self.tokens[i].text.to_vec();
        let mut end = i + 1;
        while self.symbol(end, "[")
            && matches!(self.kind(end + 1), Some(Kind::Str | Kind::Number))
            && self.symbol(end + 2, "]")
            && end < i + 3 * MAX_LEVELS
        {
            key.push(b'[');
            key.extend_from_slice(self.tokens[end + 1].text);
            end += 3;
        }
        (key, end)
    }

    fn lookup(&self, key: &[u8]) -> Taint {
        let scope = self.scopes.last().expect("the file's own scope is never removed");
        let entries = scope.variables.get(&any_entry(key)).copied();
        // What is known of the entry, or else of the list that holds it.
        let mut known = key;
        loop {
            if let Some(&taint) = scope.variables.get(known) {
                return taint | entries.unwrap_or_default();
            }
            let Some(list) = known.iter().rposition(|&b| b == b'[') else { break };
            known = &known[..list];
        }
        let mut parts = key.split(|&b| b == b'[');
        let (name, index) = (parts.next().unwrap_or(key), parts.next());
        if let Some(taint) = entries.filter(|_| !is_request_variable(name)) {
            return taint;
        }
        if is_request_variable(name) {
            return INPUT;
        }
        match (name, index) {
            (b"$_SERVER", Some(index)) => return server_value(index),
            (b"$GLOBALS", Some(index)) => {
                let global = [b"$", index].concat();
                return match self.globals.get(&global).or_else(|| self.globals.get(&any_entry(&global))) {
                    Some(&taint) => taint,
                    None if is_request_variable(&global) => INPUT,
                    None => CLEAN,
                };
            }
            _ => {}
        }
        if scope.visitor_sets_the_rest && !name.starts_with(b"$_") && name != b"$this" && name != b"$GLOBALS" {
            return INPUT;
        }
        CLEAN
    }

    /// True if the variable at `i` is a static property, as in `self::$x`.
    fn is_static(&self, i: usize) -> bool {
        i > 0 && self.symbol(i - 1, "::")
    }

    fn text(&self, from: usize, to: usize) -> Option<Vec<u8>> {
        self.text_at_depth(from, to.min(self.tokens.len()), 0)
    }

    /// The text that the expression in `from..to` always gives, if it can be worked
    /// out: strings, joined or passed through common text functions.
    fn text_at_depth(&self, from: usize, to: usize, depth: usize) -> Option<Vec<u8>> {
        // Long lists and data are not names of functions.
        if from >= to || to - from > 512 || depth > MAX_DEPTH {
            return None;
        }
        let mut out = Vec::new();
        let mut i = from;
        loop {
            i += usize::from(self.symbol(i, "@"));
            let token = *self.tokens.get(i).filter(|_| i < to)?;
            let mut piece = match token.kind {
                Kind::Str if self.src.get(token.offset) == Some(&b'"') => unescape(token.text),
                Kind::Str | Kind::Number => token.text.to_vec(),
                Kind::Variable if !self.is_static(i) => self.scopes.last()?.texts.get(token.text)?.clone(),
                Kind::Symbol if token.text == b"-" && self.kind(i + 1) == Some(Kind::Number) => {
                    i += 1;
                    [b"-", self.tokens[i].text].concat()
                }
                Kind::Symbol if token.text == b"(" => {
                    let close = self.partner[i];
                    let inner = self.text_at_depth(i + 1, close.min(to), depth + 1)?;
                    i = close;
                    inner
                }
                Kind::Name if self.symbol(i + 1, "(") => {
                    let close = self.partner[i + 1];
                    if close >= to {
                        return None;
                    }
                    let mut args = Vec::new();
                    let mut start = i + 2;
                    while start < close {
                        let mut end = start;
                        while end < close && !self.symbol(end, ",") {
                            end = self.after_bracket(end);
                        }
                        args.push(self.text_at_depth(start, end.min(close), depth + 1)?);
                        start = end + 1;
                    }
                    i = close;
                    call_text_function(&lower(token.text), &args)?
                }
                _ => return None,
            };
            i += 1;
            while i < to && (self.symbol(i, "[") || self.symbol(i, "{")) {
                let close = self.partner[i];
                let index = number_with_sign(&self.text_at_depth(i + 1, close.min(to), depth + 1)?)?;
                let index = if index < 0 { index + piece.len() as i64 } else { index };
                piece = vec![*piece.get(usize::try_from(index).ok()?)?];
                i = close + 1;
            }
            out.extend_from_slice(&piece);
            if out.len() > MAX_TEXT {
                return None;
            }
            if i >= to {
                return Some(out);
            }
            if !self.symbol(i, ".") {
                return None;
            }
            i += 1;
        }
    }

    fn after_bracket(&self, i: usize) -> usize {
        if self.symbol(i, "(") || self.symbol(i, "[") || self.symbol(i, "{") {
            self.partner[i].saturating_add(1)
        } else {
            i + 1
        }
    }

    /// Reads the variable at `i` with its indexes and properties. Returns its
    /// taint and the index after it.
    fn variable(&mut self, i: usize) -> (Taint, usize) {
        let is_static = self.is_static(i);
        let (key, mut i) = self.variable_key(i);
        let mut taint =
            if is_static { self.properties.get(&key[1..]).copied().unwrap_or_default() } else { self.lookup(&key) };
        loop {
            self.steps += 1;
            if self.symbol(i, "[") {
                // `$pages[$_GET['p']]` can only be one of the pages.
                i = self.after_group(i, "[");
            } else if (self.symbol(i, "->") || self.symbol(i, "?->") || self.symbol(i, "::"))
                && matches!(self.kind(i + 1), Some(Kind::Name | Kind::Variable))
                && !self.symbol(i + 2, "(")
            {
                let name = self.tokens[i + 1].text;
                let name = name.strip_prefix(b"$").unwrap_or(name);
                taint |= self.properties.get(name).copied().unwrap_or_default();
                i += 2;
            } else {
                return (taint, i);
            }
        }
    }

    fn template(&self, token: Token) -> Taint {
        let text = token.text;
        let mut taint = CLEAN;
        let mut i = 0;
        while i + 1 < text.len() {
            if text[i] == b'\\' {
                i += 2;
                continue;
            }
            if text[i] != b'$' || !name_start(text[i + 1]) {
                i += 1;
                continue;
            }
            let mut end = i + 1;
            while end < text.len() && name_char(text[end]) {
                end += 1;
            }
            let mut key = text[i..end].to_vec();
            if key == b"$_SERVER" {
                // "{$_SERVER['HTTP_X']}" or "$_SERVER[HTTP_X]"
                let index = text[end..].strip_prefix(b"[").unwrap_or(b"").trim_ascii_start();
                let index = index.strip_prefix(b"'").unwrap_or(index);
                let len = index.iter().position(|&b| !name_char(b)).unwrap_or(index.len());
                key.push(b'[');
                key.extend_from_slice(&index[..len]);
            }
            let mut found = self.lookup(&key);
            if let Some(rest) = text[end..].strip_prefix(b"->") {
                let len = rest.iter().position(|&b| !name_char(b)).unwrap_or(rest.len());
                found |= self.properties.get(&rest[..len]).copied().unwrap_or_default();
            }
            let at_start = i == 0 || (i == 1 && text[0] == b'{');
            taint |= if at_start { found } else { found.after_fixed_start() };
            i = end;
        }
        taint
    }

    /// The taint of the expression in `from..to`. Recurses only for `preg_replace`,
    /// and only so far, so deeply nested code cannot exhaust the stack.
    fn expression(&mut self, from: usize, to: usize) -> Taint {
        self.expression_at_depth(from, to, 0)
    }

    fn expression_at_depth(&mut self, from: usize, to: usize, depth: usize) -> Taint {
        let mut filters = depth;
        let to = to.min(self.tokens.len());
        let mut total = CLEAN;
        let mut i = from;
        // Whether something fixed comes before the first input.
        let mut fixed_start = false;
        // The same for each bracket around it.
        let mut outside: Vec<bool> = Vec::new();
        while i < to && self.steps < MAX_STEPS {
            self.steps += 1;
            let token = self.tokens[i];
            let mut found = CLEAN;
            let mut operand = true;
            let start = i;
            i += 1;
            match token.kind {
                Kind::Variable => {
                    // In `$a = $b`, the value is that of `$b`.
                    (found, i) = self.variable(start);
                    if start > 0 && self.word(start - 1, "new") {
                        found = found.after_filter(); // an object of the visitor's class
                    }
                    if self.is_variable_variable(start) {
                        found = self.variable_variable(start).map_or(CLEAN, |key| self.lookup(&key));
                    }
                    if self.symbol(i, "=")
                        && !(self.touching(i) && (self.symbol(i + 1, "=") || self.symbol(i + 1, ">")))
                    {
                        i += 1;
                        continue;
                    }
                    if (self.symbol(i, "->") || self.symbol(i, "?->")) && self.symbol(i + 2, "(") {
                        (found, operand) = (CLEAN, false); // the method is read next
                    }
                    if self.symbol(i, "(") {
                        // `$f($input)` might return anything; its arguments are read next.
                        operand = false;
                        if let Some(f) = self.functions.get(token.text) {
                            found |= f.returns.map(|bits| bits & REQUEST);
                        }
                    }
                }
                Kind::Template => found = self.template(token),
                Kind::Str => {
                    if token.text.eq_ignore_ascii_case(b"php://input") {
                        found = INPUT;
                    } else {
                        operand = !token.text.is_empty();
                    }
                }
                Kind::Number => {}
                Kind::Name => {
                    let name = lower(token.text);
                    if is_one_of(&name, &["function", "fn"]) {
                        break; // a closure is a value of its own
                    }
                    if start > 0 && self.word(start - 1, "new") {
                        i = self.after_group(i, "("); // an object is not what it was made from
                    } else if self.symbol(i, "(") {
                        let close = self.after_group(i, "(");
                        let method = start > 0
                            && (self.symbol(start - 1, "->")
                                || self.symbol(start - 1, "?->")
                                || self.symbol(start - 1, "::"));
                        if let Some(f) = self.functions.get(&name) {
                            found = f.returns.map(|bits| bits & REQUEST);
                            // Read the arguments only if what it returns depends on them.
                            if f.returns.any() & !REQUEST == 0 {
                                i = close;
                            } else {
                                operand = found.any() != 0;
                            }
                        } else if method {
                            // A method of something defined elsewhere.
                            i = close;
                        } else if is_one_of(
                            &name,
                            &["getallheaders", "apache_request_headers", "filter_input", "filter_input_array"],
                        ) {
                            found = INPUT;
                            i = close;
                        } else if name == b"chr" {
                            // Text spelled out in numbers, so a cast to int keeps it.
                            for k in i..close.min(to) {
                                self.steps += 1;
                                if self.kind(k) == Some(Kind::Variable) {
                                    found |= self.variable(k).0;
                                }
                            }
                            i = close;
                        } else if name == b"preg_replace"
                            && self.kind(i + 1) == Some(Kind::Str)
                            && keeps_only_some_characters(self.tokens[i + 1].text)
                            && filters < MAX_DEPTH
                        {
                            filters += 1;
                            if let Some(&(from, to)) = self.arguments(i).get(2) {
                                found = self.expression_at_depth(from, to, filters).after_filter();
                            }
                            i = close;
                        } else if is_one_of(&name, NOT_THE_VALUE) || is_one_of(&name, SHELL) {
                            i = close;
                        } else {
                            operand = false;
                        }
                    } else if is_one_of(&name, &["new", "return", "echo", "print", "clone", "array"]) {
                        operand = false;
                    }
                }
                Kind::Symbol => {
                    operand = false;
                    match token.text {
                        // Comparisons and arithmetic give true, false or a number.
                        b"=" if self.symbol(i, "=") && self.touching(start) => {
                            i = self.after_comparison(i, to);
                            (total, fixed_start) = (CLEAN, outside.last().copied().unwrap_or(false));
                        }
                        b"<" | b">" if !(start > 0 && self.symbol(start - 1, "=")) => {
                            i = self.after_comparison(i, to);
                            (total, fixed_start) = (CLEAN, outside.last().copied().unwrap_or(false));
                        }
                        b"!" if self.symbol(i, "=") => {
                            i = self.after_comparison(i, to);
                            (total, fixed_start) = (CLEAN, outside.last().copied().unwrap_or(false));
                        }
                        b">" => fixed_start = outside.last().copied().unwrap_or(false), // `'key' => value`
                        // `a ? b : c` is b or c; but `a ?: c` and `a ?? c` can be a.
                        b"?" if !self.symbol(i, "?") && !self.symbol(i, ":") => {
                            (total, fixed_start) = (CLEAN, outside.last().copied().unwrap_or(false))
                        }
                        b"?" | b":" => {
                            i += usize::from(token.text == b"?");
                            fixed_start = outside.last().copied().unwrap_or(false);
                        }
                        b"," => fixed_start = outside.last().copied().unwrap_or(false),
                        b"(" if self.symbol(i + 1, ")")
                            && ["int", "integer", "bool", "boolean", "float", "double"]
                                .iter()
                                .any(|c| self.word(i, c)) =>
                        {
                            // A cast: skip the value it applies to.
                            i += 2;
                            if self.kind(i) == Some(Kind::Variable) {
                                (_, i) = self.variable(i);
                            } else {
                                i = self.after_group(i, "(").max(i);
                            }
                        }
                        b"$" if self.symbol(i, "{") => {
                            let close = self.after_group(i, "{");
                            if let Some(text) = self.text(i + 1, close.saturating_sub(1)) {
                                found = self.lookup(&[b"$", &text[..]].concat());
                                operand = true;
                            }
                            i = close;
                        }
                        b"(" | b"[" | b"{" => outside.push(fixed_start),
                        b")" | b"]" | b"}" => {
                            outside.pop();
                        }
                        _ => {}
                    }
                }
            }
            if fixed_start {
                found = found.after_fixed_start();
            }
            total |= found;
            fixed_start |= operand && found.any() == 0;
        }
        total
    }

    /// Skips the right side of a comparison.
    fn after_comparison(&mut self, mut i: usize, to: usize) -> usize {
        while i < to && self.steps < MAX_STEPS {
            self.steps += 1;
            if self.kind(i) == Some(Kind::Symbol) {
                match self.tokens[i].text {
                    b"(" | b"[" | b"{" => {
                        i = self.partner[i].saturating_add(1);
                        continue;
                    }
                    b")" | b"]" | b"}" | b"?" | b"," | b"&" | b"|" => return i,
                    _ => {}
                }
            }
            i += 1;
        }
        i.min(to)
    }

    fn report(&mut self, at: usize, kind: &'static str, detail: &str) {
        let offset = self.tokens[at].offset;
        if self.hits.len() < MAX_HITS && self.hits.last().is_none_or(|h| h.offset != offset) {
            self.hits.push(Hit { kind, detail: detail.into(), offset });
        }
    }

    /// Something dangerous happens with `bits` of a value. Reports it if they
    /// include the request, and remembers it if they include parameters.
    fn sink(&mut self, at: usize, bits: u32, needs_whole: bool, kind: &'static str, detail: &str) {
        if bits & REQUEST != 0 {
            self.report(at, kind, detail);
        }
        if bits & !REQUEST != 0
            && let Some(name) = self.scope().function.clone()
        {
            let f = self.functions.entry(name).or_default();
            *(if needs_whole { &mut f.whole } else { &mut f.any }) |= bits & !REQUEST;
        }
    }

    /// A file is written. `name` and `contents` say who chooses them.
    fn write(&mut self, at: usize, name: u32, contents: u32) {
        if name & contents & REQUEST != 0 {
            self.report(at, "write", "Visitor input is saved as a file that the visitor names, or as a PHP file");
        } else if name != 0
            && contents != 0
            && let Some(function) = self.scope().function.clone()
        {
            let writes = &mut self.functions.entry(function).or_default().writes;
            if writes.len() < MAX_REMEMBERED && !writes.contains(&(name, contents)) {
                writes.push((name, contents));
            }
        }
    }

    /// A function known from this file is called with `args`.
    fn call(&mut self, at: usize, key: &[u8], args: &[Taint]) {
        let Some(f) = self.functions.get(key).cloned() else {
            return;
        };
        self.steps += args.len() + f.writes.len() + f.stores.len();
        // Replaces parameters by what is passed for them.
        let pass = |bits: u32, of: fn(Taint) -> u32| {
            let passed = args.iter().take(31).enumerate().filter(|(n, _)| bits & (2 << n) != 0);
            passed.fold(bits & REQUEST, |all, (_, &arg)| all | of(arg))
        };
        let detail = "Visitor input is passed to a function in this file that runs it or saves it as a file";
        self.sink(at, pass(f.any, Taint::any), false, "function", detail);
        self.sink(at, pass(f.whole, Taint::chosen), true, "function", detail);
        for &(name, contents) in &f.writes {
            self.write(at, pass(name, Taint::unchecked), pass(contents, Taint::any));
        }
        for (property, taint) in f.stores {
            let value = args.iter().take(31).enumerate().fold(CLEAN, |all, (n, &arg)| {
                let bit = 2 << n;
                let arg = if taint.whole & bit != 0 {
                    arg
                } else if taint.part & bit != 0 {
                    arg.after_fixed_start()
                } else if taint.weak & bit != 0 {
                    arg.after_filter()
                } else if taint.checked & bit != 0 {
                    arg.after_check()
                } else {
                    CLEAN
                };
                all | arg
            });
            self.store(property, value);
        }
    }

    fn store(&mut self, property: Vec<u8>, value: Taint) {
        if value.any() & !REQUEST != 0
            && let Some(function) = self.scope().function.clone()
        {
            let stores = &mut self.functions.entry(function).or_default().stores;
            if stores.len() < MAX_REMEMBERED && !stores.iter().any(|(p, v)| *p == property && *v == value) {
                stores.push((property.clone(), value));
            }
        }
        *self.properties.entry(property).or_default() |= value.map(|bits| bits & REQUEST);
    }

    /// The function called `name` runs with `args`: one of PHP's own that runs
    /// code or commands, or one from this file.
    fn run(&mut self, at: usize, name: &[u8], args: &[Taint]) {
        let first = args.first().copied().unwrap_or_default();
        if is_one_of(name, &["eval", "create_function", "assert"]) {
            let bits = args.iter().fold(0, |bits, a| bits | a.any());
            self.sink(at, bits, false, "eval", "Visitor input ends up being run as code");
        } else if is_one_of(name, SHELL) {
            self.shell(at, first);
        } else {
            self.call(at, name, args);
        }
    }

    /// The name under which the function given as the argument `from..to` is known:
    /// a closure by its place, a variable, or text.
    fn function_given(&self, from: usize, to: usize) -> Option<Vec<u8>> {
        let at = from + usize::from(self.word(from, "static"));
        if self.word(at, "function") || self.word(at, "fn") {
            return Some(closure_name(at));
        }
        if let Some(text) = self.text(from, to) {
            let text = lower(&text);
            return Some(text.windows(2).position(|w| w == b"::").map_or(text.clone(), |p| text[p + 2..].to_vec()));
        }
        if to == from + 1 && self.kind(from) == Some(Kind::Variable) {
            return Some(self.tokens[from].text.to_vec());
        }
        // [$object, 'method']
        let last = (from..to).rev().find(|&k| self.kind(k) == Some(Kind::Str))?;
        let list = self.symbol(from, "[") || self.word(from, "array");
        list.then(|| lower(self.tokens[last].text))
    }

    fn shell(&mut self, at: usize, command: Taint) {
        self.sink(at, command.chosen(), true, "shell", "Visitor input is run as a shell command");
        if self.strict {
            let detail = "Visitor input is part of a shell command: a backdoor, or a security hole in ordinary code";
            self.sink(at, command.unchecked() | command.weak, false, "shell-part", detail);
        }
    }

    fn read_file(&mut self) {
        self.scopes = vec![Scope { end: usize::MAX, ..Scope::default() }];
        let mut i = 0;
        while i < self.tokens.len() && self.steps < MAX_STEPS && self.hits.len() < MAX_HITS {
            self.steps += 1;
            while self.scope().end <= i {
                self.scopes.pop();
            }
            let token = self.tokens[i];
            match token.kind {
                Kind::Variable => self.read_variable(i),
                Kind::Name => {
                    if self.word(i, "function")
                        || (self.word(i, "fn") && self.symbol(self.after_group(i + 1, "("), "="))
                    {
                        i = self.read_function(i);
                        continue;
                    }
                    self.read_name(i);
                }
                Kind::Template if self.src.get(token.offset) == Some(&b'`') => {
                    let taint = self.template(token);
                    self.shell(i, taint);
                }
                Kind::Symbol if token.text == b"(" && self.starts_expression(i) => self.read_called_group(i, i),
                Kind::Symbol if token.text == b"$" && self.symbol(i + 1, "{") => self.read_called_group(i, i + 1),
                Kind::Symbol if token.text == b"[" && self.starts_expression(i) => self.read_list(i),
                _ => {}
            }
            i += 1;
        }
    }

    /// Enters a function's scope. Returns the index to go on from.
    fn read_function(&mut self, at: usize) -> usize {
        let mut i = at + 1;
        i += usize::from(self.symbol(i, "&"));
        let name = (self.kind(i) == Some(Kind::Name)).then(|| lower(self.tokens[i].text));
        i += usize::from(name.is_some());
        if !self.symbol(i, "(") {
            return at + 1;
        }
        let mut variables = HashMap::new();
        let mut texts = HashMap::new();
        let mut inherits = false;
        let name = name.unwrap_or_else(|| {
            // A closure can use variables from outside. Assume it does.
            let inside_too_many = self.scopes.len() > MAX_NESTED;
            let scope = self.scope();
            if inside_too_many {
                return closure_name(at);
            }
            variables = scope.variables.iter().map(|(k, v)| (k.clone(), v.map(|bits| bits & REQUEST))).collect();
            texts = scope.texts.clone();
            inherits = scope.visitor_sets_the_rest;
            self.steps += 16 * variables.len() + texts.values().map(|t: &Vec<u8>| 16 + t.len()).sum::<usize>();
            // `$f = function` is known by the variable.
            let at = at - usize::from(at > 0 && self.word(at - 1, "static"));
            if at > 1 && self.symbol(at - 1, "=") && self.kind(at - 2) == Some(Kind::Variable) {
                self.tokens[at - 2].text.to_vec()
            } else {
                closure_name(at + usize::from(self.word(at, "static")))
            }
        });
        for (n, (from, to)) in self.arguments(i).into_iter().enumerate() {
            let parameter = (from..to).find(|&k| self.kind(k) == Some(Kind::Variable));
            if let Some(k) = parameter {
                let bit = if n < 31 { 2 << n } else { 0 };
                texts.remove(self.tokens[k].text);
                variables.insert(self.tokens[k].text.to_vec(), Taint { whole: bit, ..CLEAN });
            }
        }
        i = self.after_group(i, "(");
        let arrow = self.word(at, "fn");
        while i < self.tokens.len() && !self.symbol(i, "{") {
            self.steps += 1;
            if arrow && self.symbol(i, "=") && self.symbol(i + 1, ">") {
                break;
            }
            if self.symbol(i, ";") {
                return i; // no body
            }
            i += 1;
        }
        if i >= self.tokens.len() {
            return i;
        }
        if arrow {
            let end = self.end_of_expression(i + 2);
            self.scopes.push(Scope {
                variables,
                texts,
                visitor_sets_the_rest: inherits,
                function: Some(name.clone()),
                php_files: HashSet::new(),
                from_lists: HashSet::new(),
                end,
            });
            let value = self.expression(i + 2, end);
            self.functions.entry(name).or_default().returns |= value;
            return i + 2;
        }
        self.scopes.push(Scope {
            variables,
            visitor_sets_the_rest: inherits,
            function: Some(name),
            texts,
            php_files: HashSet::new(),
            from_lists: HashSet::new(),
            end: self.partner[i],
        });
        i + 1
    }

    /// The value of the expression in `from..to`, when it may be a file name. If it
    /// starts and ends with something fixed, such as `'logs/' . $x . '.txt'`, then the
    /// visitor cannot name a PHP file with it.
    fn value(&mut self, from: usize, to: usize) -> Taint {
        let mut value = self.expression(from, to);
        let last = to.checked_sub(1).filter(|&i| i > from).and_then(|i| self.tokens.get(i));
        if last.is_some_and(|t| {
            let text = t.text.to_ascii_lowercase();
            matches!(t.kind, Kind::Str | Kind::Template) && DATA_FILES.iter().any(|e| text.ends_with(e.as_bytes()))
        }) {
            value.checked |= std::mem::take(&mut value.part);
        }
        value
    }

    fn assign(&mut self, name: Vec<u8>, taint: Taint) {
        let entry = [&name[..], b"["].concat();
        let scope = self.scopes.last_mut().expect("the file's own scope is never removed");
        if scope.variables.contains_key(&any_entry(&name)) {
            self.steps += scope.variables.len();
            scope.variables.retain(|key, _| !key.starts_with(&entry));
        }
        scope.variables.insert(name, taint);
    }

    /// Handles assignments to, and calls through, the variable at `i`.
    fn read_variable(&mut self, i: usize) {
        let (mut key, after) = self.variable_key(i);
        let mut name = self.tokens[i].text.to_vec();
        if self.is_variable_variable(i) {
            let Some(known) = self.variable_variable(i) else {
                // `self::$$name = ` sets a property instead.
                if i < 2 || !self.symbol(i - 2, "::") {
                    let name = self.lookup(&key);
                    self.set_named_variable(i, (i, after), name, after);
                }
                return;
            };
            (key, name) = (known.clone(), known);
        }
        if name == b"$GLOBALS" && self.symbol(i + 1, "[") && self.scopes.len() == 1 {
            let close = self.partner[i + 1].min(self.tokens.len());
            if self.assigns(close + 1) {
                let name = self.expression(i + 2, close);
                self.set_named_variable(i, (i + 2, close), name, close + 1);
            }
        }
        let mut end = i + 1;
        let mut property = self.is_static(i).then(|| name[1..].to_vec());
        let mut indexed = false;
        loop {
            self.steps += 1;
            if self.symbol(end, "[") {
                end = self.after_group(end, "[");
                indexed = true;
            } else if (self.symbol(end, "->") || self.symbol(end, "?->") || self.symbol(end, "::"))
                && matches!(self.kind(end + 1), Some(Kind::Name | Kind::Variable))
            {
                if self.symbol(end + 2, "(") {
                    // `$object->$method(...)`
                    if self.kind(end + 1) == Some(Kind::Variable) {
                        let class = self.lookup(&key).chosen();
                        let method = self.lookup(self.tokens[end + 1].text).chosen();
                        if property.is_none() {
                            let detail = "Visitor input chooses the class and which of its functions runs";
                            self.sink(i, class & method, true, "call", detail);
                        }
                        self.called_by_variable(i, end + 1, end + 2, true);
                    }
                    return;
                }
                let name = self.tokens[end + 1].text;
                property = Some(name.strip_prefix(b"$").unwrap_or(name).to_vec());
                end += 2;
            } else {
                break;
            }
        }
        if self.symbol(end, "(") {
            if i > 0 && self.word(i - 1, "new") {
                // Plenty of code picks a class by name. A backdoor also gives it input.
                let class = self.variable(i).0.whole;
                let args = self.argument_taints(end);
                if self.strict || args.iter().any(|a| a.any() & REQUEST != 0) {
                    self.sink(i, class, true, "class", "Visitor input chooses which class is used");
                }
            } else if self.is_static(i) {
                self.called_by_variable(i, i, end, true); // `Name::$method()`
            } else if property.is_none() && (i == 0 || !(self.symbol(i - 1, "->") || self.symbol(i - 1, "?->"))) {
                self.called_by_variable(i, i, end, false);
            }
            return;
        }
        // `=`, `.=` or `??=`, but not `==` or `=>`.
        let mut at = end;
        let appends = self.symbol(at, ".") && self.touching(at) && self.symbol(at + 1, "=");
        at += usize::from(appends);
        while self.symbol(at, "?") {
            at += 1;
        }
        if !self.assigns(at) {
            return;
        }
        let to = self.end_of_expression(at + 1);
        let mut value = self.value(at + 1, to);
        if let Some(property) = property {
            return self.store(property, value);
        }
        // `$name = trim($name);` is still a name from the list.
        let from_list = !indexed && self.uses_list_entry(at + 1, to);
        if from_list { self.scope().from_lists.insert(name.clone()) } else { self.scope().from_lists.remove(&name) };
        let php = self.names_php_file(at + 1, to);
        if php && !indexed { self.scope().php_files.insert(name.clone()) } else { self.scope().php_files.remove(&name) };
        let mut text = self.text(at + 1, to).filter(|_| !indexed);
        self.steps += text.as_ref().map_or(0, Vec::len);
        if appends {
            value = value.after_fixed_start();
            text = text
                .and_then(|t| Some([&self.scope().texts.get(&name)?[..], &t].concat()))
                .filter(|t| t.len() <= MAX_TEXT);
        }
        match text {
            Some(text) => self.scope().texts.insert(name.clone(), text),
            None => self.scope().texts.remove(&name),
        };
        if !indexed {
            let value = if appends { self.lookup(&name) | value } else { value };
            return self.assign(name, value);
        }
        // `$list['a'] = ` replaces an entry; `$list['a'][] = ` and `$list[$i] = ` add.
        for (at, _) in key.iter().enumerate().filter(|&(_, &b)| b == b'[') {
            *self.scope().variables.entry(any_entry(&key[..at])).or_default() |= value;
        }
        if after == end && !appends {
            self.assign(key, value);
        } else {
            let value = self.lookup(&key) | value;
            self.scope().variables.insert(key, value);
        }
    }

    fn argument_taints(&mut self, open: usize) -> Vec<Taint> {
        self.arguments(open).into_iter().map(|(from, to)| self.expression(from, to)).collect()
    }

    /// `name` says who chooses the function that is called with `args`. Old code
    /// often runs the function named in the address if it exists. A backdoor also
    /// gives it input.
    fn called(&mut self, at: usize, name: Taint, args: &[Taint], kind: &'static str) {
        let weak = if args.iter().any(|a| a.any() != 0) { name.weak } else { 0 };
        self.sink(at, name.whole | weak, true, kind, "Visitor input chooses which function runs");
    }

    /// `(...)(...)` or `${...}(...)`: what is called is in the brackets at `open`.
    fn read_called_group(&mut self, at: usize, open: usize) {
        let close = self.partner[open];
        if !self.symbol(close.saturating_add(1), "(") {
            if at != open && self.assigns(close.saturating_add(1)) && (at == 0 || !self.symbol(at - 1, "::")) {
                let name = self.expression(open + 1, close);
                self.set_named_variable(at, (open + 1, close), name, close + 1);
            }
            return;
        }
        let args = self.argument_taints(close + 1);
        if at != open {
            // Nobody writes this, except to hide the name.
            let bits = args.iter().fold(0, |bits, a| bits | a.any());
            return self.sink(at, bits, false, "call", "Visitor input is passed to a function whose name is hidden");
        }
        let name = self.expression(open + 1, close);
        self.called(at, name, &args, "call");
        if let Some(function) = self.function_given(open + 1, close) {
            self.run(at, &function, &args);
        }
    }

    /// `list($a, $b) = ...` or `[$a, $b] = ...`, with the list in the brackets at `open`.
    fn read_list(&mut self, open: usize) {
        let at = self.partner[open].saturating_add(1);
        if !self.assigns(at) {
            return;
        }
        let to = self.end_of_expression(at + 1);
        let value = self.expression(at + 1, to);
        for i in open..at {
            self.steps += 1;
            if self.kind(i) == Some(Kind::Variable) {
                self.set(Some(&(i, i + 1)), value);
                let name = self.tokens[i].text.to_vec();
                self.scope().from_lists.insert(name);
            }
        }
    }

    /// True if there is a plain `=` at `i`, not `==` or `=>`.
    fn assigns(&self, i: usize) -> bool {
        self.symbol(i, "=") && !(self.touching(i) && (self.symbol(i + 1, "=") || self.symbol(i + 1, ">")))
    }

    fn uses_list_entry(&mut self, from: usize, to: usize) -> bool {
        if self.scope().from_lists.is_empty() {
            return false;
        }
        let to = to.min(self.tokens.len());
        self.steps += to.saturating_sub(from);
        let Some(scope) = self.scopes.last() else { return false };
        self.tokens[from.min(to)..to].iter().any(|t| t.kind == Kind::Variable && scope.from_lists.contains(t.text))
    }

    /// `$$name = ...`, `${...} = ...` or `$GLOBALS[...] = ...`, where the name is
    /// between the tokens `named` and the `=` would be at `equals`.
    fn set_named_variable(&mut self, at: usize, named: (usize, usize), name: Taint, equals: usize) {
        if name.whole & REQUEST == 0 || !self.assigns(equals) {
            return;
        }
        self.scope().visitor_sets_the_rest = true;
        let to = self.end_of_expression(equals + 1);
        let value = self.value(equals + 1, to);
        // Old sites turn every form field into a variable with a loop.
        if value.whole & REQUEST != 0 && (self.strict || !self.uses_list_entry(named.0, named.1)) {
            self.report(at, "variable", "Visitor input chooses which variable is set, and its value");
        }
    }

    /// True if a new expression can start after token `i - 1`.
    fn starts_expression(&self, i: usize) -> bool {
        let Some(prev) = i.checked_sub(1).and_then(|k| self.tokens.get(k)) else { return true };
        match prev.kind {
            Kind::Symbol => !matches!(prev.text, b")" | b"]" | b"$"),
            Kind::Name => ["echo", "return", "print", "php"].iter().any(|w| self.word(i - 1, w)),
            _ => false,
        }
    }

    /// The variable that `$$name` at `i` stands for, if the text of `$name` is known.
    fn variable_variable(&self, i: usize) -> Option<Vec<u8>> {
        let text = self.scopes.last()?.texts.get(self.tokens[i].text)?;
        Some([b"$", &text[..]].concat())
    }

    fn is_variable_variable(&self, i: usize) -> bool {
        i > 0 && self.symbol(i - 1, "$") && self.touching(i - 1)
    }

    /// `$name(...)`, where the arguments open at `open`.
    fn called_by_variable(&mut self, at: usize, name: usize, open: usize, method: bool) {
        let (mut key, after) = self.variable_key(name);
        // `Name::$method()` uses a variable, not a static property.
        let taint = if method { self.lookup(&key) } else { self.variable(name).0 };
        let args = self.argument_taints(open);
        // Choosing one of an object's methods is common, and far less than any function.
        if !method || self.strict {
            self.called(at, taint, &args, if method { "method" } else { "call" });
        }
        if after != open {
            return; // one of a list
        }
        if let Some(text) = self.scope().texts.get(&key) {
            key = lower(text);
        }
        if method { self.call(at, &key, &args) } else { self.run(at, &key, &args) }
    }

    fn mark_checked(&mut self, from: usize, to: usize, after: fn(Taint) -> Taint) {
        for i in from..to.min(self.tokens.len()) {
            self.steps += 1;
            if self.kind(i) == Some(Kind::Variable) {
                let (key, _) = self.variable_key(i);
                let taint = after(self.lookup(&key));
                if taint.any() != 0 {
                    self.scope().variables.insert(key, taint);
                }
            }
        }
    }

    fn set(&mut self, argument: Option<&(usize, usize)>, taint: Taint) {
        if let Some(&(from, _)) = argument
            && self.kind(from) == Some(Kind::Variable)
        {
            let name = self.tokens[from].text.to_vec();
            self.scope().texts.remove(&name);
            self.assign(name, taint);
        }
    }

    fn read_name(&mut self, i: usize) {
        let name = lower(self.tokens[i].text);
        let member = i > 0 && ["->", "?->", "::"].iter().any(|s| self.symbol(i - 1, s));
        let call = self.symbol(i + 1, "(");
        if !member {
            match &name[..] {
                b"include" | b"include_once" | b"require" | b"require_once" => {
                    let to = self.end_of_expression(i + 1);
                    let bits = self.expression(i + 1, to).whole;
                    return self.sink(i, bits, true, "include", "Visitor input chooses which file runs");
                }
                b"return" => {
                    let to = self.end_of_expression(i + 1);
                    let value = self.expression(i + 1, to);
                    let php = self.names_php_file(i + 1, to);
                    if let Some(f) = self.scope().function.clone() {
                        let f = self.functions.entry(f).or_default();
                        f.returns |= value;
                        f.returns_php_file |= php;
                    }
                    return;
                }
                b"list" if call => return self.read_list(i + 1),
                b"foreach" if call => return self.read_foreach(i + 1),
                _ => {}
            }
        }
        if !call {
            if name == b"global" {
                let end = self.end_of_statement(i);
                for k in i..end {
                    if self.kind(k) == Some(Kind::Variable) {
                        let name = self.tokens[k].text;
                        let taint = self.globals.get(name).or_else(|| self.globals.get(&any_entry(name)));
                        let taint = taint.copied().unwrap_or_default();
                        self.assign(name.to_vec(), taint);
                    }
                }
            }
            return;
        }
        if i > 0 && self.word(i - 1, "new") {
            let args = self.argument_taints(i + 1);
            if is_one_of(&name, &["reflectionfunction", "reflectionmethod"]) {
                let bits = args.iter().fold(0, |bits, a| bits | a.chosen());
                self.sink(i, bits, true, "call", "Visitor input chooses which function runs");
            } else if name == b"reflectionclass" {
                let bits = args.first().map_or(0, |a| a.whole);
                self.sink(i, bits, true, "class", "Visitor input chooses which class is used");
            }
            return self.call(i, b"__construct", &args);
        }
        let args = self.arguments(i + 1);
        if member || self.functions.contains_key(&name) {
            let taints = self.argument_taints(i + 1);
            self.call(i, &name, &taints);
            if member {
                return;
            }
        }
        let taint = |flow: &mut Self, n: usize| args.get(n).map_or(CLEAN, |&(from, to)| flow.expression(from, to));

        if is_one_of(&name, &["eval", "create_function", "assert"]) || is_one_of(&name, SHELL) {
            let taints = self.argument_taints(i + 1);
            return self.run(i, &name, &taints);
        }
        if let Some(&(_, n)) = CALLBACKS.iter().find(|(f, _)| f.as_bytes() == name) {
            // Which argument goes where depends on the function, so any may.
            let others = (0..args.len()).filter(|&k| k != n).fold(CLEAN, |all, k| all | taint(self, k));
            let method = args.get(n).is_some_and(|&(from, _)| self.symbol(from, "[") || self.word(from, "array"));
            if !method || self.strict {
                let callback = taint(self, n);
                self.called(i, callback, &[others], if method { "method" } else { "call" });
            }
            if let Some(function) = args.get(n).and_then(|&(from, to)| self.function_given(from, to)) {
                self.run(i, &function, &[others; 4]);
            }
            return;
        }
        match &name[..] {
            b"preg_replace" => {
                let runs = args.first().is_some_and(|&(from, _)| {
                    self.kind(from) == Some(Kind::Str) && has_e_modifier(self.tokens[from].text)
                });
                if runs {
                    let bits = taint(self, 1).any() | taint(self, 2).any();
                    self.sink(i, bits, false, "eval", "Visitor input ends up being run as code");
                } else {
                    // The visitor can add the `e` modifier to a pattern of their own.
                    let pattern = taint(self, 0).whole;
                    let code = taint(self, 1).whole;
                    self.sink(i, pattern & code, true, "eval", "Visitor input ends up being run as code");
                }
            }
            b"file_put_contents" | b"copy" | b"fwrite" | b"fputs" => {
                // The visitor chooses both the file and what is in it. For fwrite,
                // a file opened under a visitor's name makes the handle tainted.
                let (file, data) = if name == b"copy" { (1, 0) } else { (0, 1) };
                let (from, to) = args.get(file).copied().unwrap_or_default();
                let place = self.value(from, to).unchecked();
                let content = taint(self, data);
                if self.ends_in_php(from, to) {
                    self.write(i, REQUEST, content.any());
                } else {
                    self.write(i, place, content.any());
                    if self.names_php_file(from, to) {
                        // Installers do this too, but add the input to a text of their own.
                        self.write(i, REQUEST, content.chosen());
                    }
                }
            }
            b"filter_var" | b"filter_input" if (i..self.partner[i + 1].min(self.tokens.len())).any(|k| self.word(k, "FILTER_CALLBACK")) => {
                let (from, to) = args.last().copied().unwrap_or_default();
                let value = if name == b"filter_var" { taint(self, 0) } else { INPUT };
                let callback = self.expression(from, to);
                self.called(i, callback, &[value], "call");
                // ['options' => function]
                let arrow = (from..to).rev().find(|&k| self.symbol(k, "=") && self.symbol(k + 1, ">"));
                if let Some(at) = arrow {
                    let end = self.end_of_expression(at + 2);
                    if let Some(function) = self.function_given(at + 2, end) {
                        self.run(i, &function, &[value]);
                    }
                }
            }
            b"preg_match" | b"preg_match_all" => {
                let found = taint(self, 1);
                self.set(args.get(2), found);
            }
            b"parse_str" | b"mb_parse_str" => {
                let found = taint(self, 0);
                match args.get(1) {
                    Some(_) => self.set(args.get(1), found),
                    None => self.scope().visitor_sets_the_rest |= found.any() & REQUEST != 0,
                }
            }
            b"extract" => {
                let found = taint(self, 0);
                self.scope().visitor_sets_the_rest |= found.any() & REQUEST != 0;
            }
            _ => {}
        }
        if is_one_of(&name, CHECKS) {
            for &(from, to) in &args {
                self.mark_checked(from, to, Taint::after_check);
            }
        } else if is_one_of(&name, EXISTS) {
            for &(from, to) in &args {
                self.mark_checked(from, to, Taint::after_filter);
            }
        } else if name == b"isset" {
            // `isset($pages[$p])` checks `$p`, but `isset($p)` does not.
            for &(from, to) in &args {
                if let Some(index) = (from..to).find(|&k| self.symbol(k, "[")) {
                    self.mark_checked(index, to, Taint::after_check);
                }
            }
        }
    }

    /// The same as `ends_in_php`, also through a variable or a function.
    fn names_php_file(&self, from: usize, to: usize) -> bool {
        let Some(last) = to.checked_sub(1).filter(|&i| i >= from && i < self.tokens.len()) else { return false };
        match self.kind(last) {
            Some(Kind::Variable) => self.scopes.last().is_some_and(|s| s.php_files.contains(self.tokens[last].text)),
            // `$this->path($key)`
            Some(Kind::Symbol) if self.symbol(last, ")") => {
                let open = (from..last).find(|&k| self.symbol(k, "(") && self.partner[k] == last);
                let name = open.and_then(|k| k.checked_sub(1)).filter(|&k| self.kind(k) == Some(Kind::Name));
                let function = name.and_then(|k| self.functions.get(&lower(self.tokens[k].text)));
                function.is_some_and(|f| f.returns_php_file)
            }
            _ => self.ends_in_php(from, to),
        }
    }

    /// True if the file name in `from..to` ends in a PHP extension.
    fn ends_in_php(&self, from: usize, to: usize) -> bool {
        let last = to.checked_sub(1).filter(|&i| i >= from).and_then(|i| self.tokens.get(i));
        last.is_some_and(|t| {
            let text = t.text.to_ascii_lowercase();
            matches!(t.kind, Kind::Str | Kind::Template)
                && [".php", ".phtml", ".phar", ".php5", ".php7"].iter().any(|e| text.ends_with(e.as_bytes()))
        })
    }

    /// `foreach (list as $key => $value)`
    fn read_foreach(&mut self, open: usize) {
        let close = self.partner[open].min(self.tokens.len());
        let Some(word) = (open + 1..close).find(|&i| self.word(i, "as")) else {
            return;
        };
        self.steps += word - open;
        let taint = self.expression(open + 1, word);
        for i in word..close {
            if self.kind(i) == Some(Kind::Variable) {
                let name = self.tokens[i].text.to_vec();
                self.scope().texts.remove(&name);
                self.scope().from_lists.insert(name.clone());
                self.assign(name, taint);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(code: &str) -> Vec<&'static str> {
        find_input_flows(format!("<?php {code}").as_bytes(), false).0.iter().map(|h| h.kind).collect()
    }

    #[test]
    fn follows_input() {
        for (code, kind) in [
            ("$a = $_POST['x']; $b = trim($a); eval($b);", "eval"),
            ("$a = 'echo 1;'; $a .= $_GET['x']; eval($a);", "eval"),
            ("$a = \"{$_COOKIE['c']} 2>&1\"; system($a);", "shell"),
            ("$c = $_SERVER['HTTP_X_KEY']; echo `$c`;", "shell"),
            ("$f = $_GET['f']; $f('x');", "call"),
            ("$f = $_GET['f'] ?? 'x'; call_user_func($f, 1);", "call"),
            ("$p = $_REQUEST['p']; include $p;", "include"),
            ("foreach ($_POST as $k => $v) { $k($v); }", "call"),
            ("extract($_REQUEST); $a($b);", "call"),
            ("$p = isset($_GET['p']) ? $_GET['p'] : 'name'; $$p = $_GET['v'];", "variable"),
            ("$$_GET['p'] = $_GET['v'];", "variable"),
            ("${$_GET['p']} = $_GET['v'];", "variable"),
            ("$GLOBALS[$_GET['p']] = $_GET['v'];", "variable"),
            ("foreach ($_POST as $k => $v) { ${$k} = $v; } include $tpl;", "include"),
            ("parse_str($_SERVER['QUERY_STRING'], $o); $o['f']($o['a']);", "call"),
            ("preg_match('/a(.*)/', $_POST['x'], $m); eval($m[1]);", "eval"),
            ("$h = getallheaders(); copy('php://input', __DIR__ . '/' . $h['N']);", "write"),
            ("$d = file_get_contents('php://input'); file_put_contents('x.php', $d);", "write"),
            ("$h = fopen($_GET['n'], 'w'); fwrite($h, $_POST['d']);", "write"),
            ("function run($c) { return eval($c); } run($_POST['x']);", "function"),
            ("function get() { return $_POST['x']; } eval(get());", "eval"),
            ("run(get()); function run($c) { system($c); } function get() { return $_GET['x']; }", "function"),
            ("class A { function a() { $this->c = $_GET['c']; } function b() { eval($this->c); } }", "eval"),
            ("$f = function () use ($x) { eval($_POST['a']); };", "eval"),
            ("$f = function ($c) { return eval($c); }; $f($_POST['x']);", "function"),
            ("$f = fn($c) => system($c); $f($_POST['x']);", "function"),
            ("array_map(function ($c) { system($c); }, $_POST);", "function"),
            ("array_map('system', $_POST);", "shell"),
            ("ob_start($_GET['f']);", "call"),
            ("$f = str_replace('#', '', 'sy#st#em'); $f($_GET['c']);", "shell"),
            ("$a = \"\\x73ys\"; $a .= 'tem'; $a($_GET['c']);", "shell"),
            ("$a = 'metsys'; $f = strrev($a); $f($_GET['c']);", "shell"),
            ("$a = 'mestys'; $f = $a[2].'y'.$a[2].$a[3].$a[1].$a[0]; $f($_GET['c']);", "shell"),
            ("$f = base64_decode('YXNzZXJ0'); $f($_GET['c']);", "eval"),
            ("$f = chr(101).chr(0x78).'ec'; $f($_GET['c']);", "shell"),
            ("$n = $_POST['d']; new $n($_POST['a']);", "class"),
            ("$f = new ReflectionFunction($_GET['f']); $f->invoke($_GET['a']);", "call"),
            ("$c = $_SERVER['HTTP_USER_AGENT']; proc_open($c, [], $p);", "shell"),
            ("$v = $GLOBALS['_GET'][$k]; system($v);", "shell"),
            ("$c = $_GET['c']; function f() { global $c; system($c); }", "shell"),
            ("class T { static function go($c) { passthru($c); } } $m = 'go'; T::$m($_GET['a']);", "function"),
            (
                "class R { static $s; static function set($k, $v) { self::$s[$k] = $v; } static function get($k) { return self::$s[$k]; } } R::set('a', $_GET['x']); eval(R::get('a'));",
                "eval",
            ),
            ("foreach (explode(',', $_GET['p']) as $p) { $s .= chr((int) $p); } eval($s);", "eval"),
            ("$f = preg_replace('/[^a-z_]/', '', $_GET['f']); $f($_GET['a']);", "call"),
            ("function save($f, $d) { file_put_contents($f, $d); } save($_GET['f'], $_POST['d']);", "write"),
            ("if (isset($_COOKIE['a'])) { $f = $_COOKIE['a']; $f($_COOKIE['b']); }", "call"),
            ("$f = $_GET['f']; if (is_callable($f)) { $f($_GET['a']); }", "call"),
            ("extract($_REQUEST); if (isset($tpl)) { include $tpl; }", "include"),
            ("$n = 'system'; ${!${''}=$n}($_GET['c']);", "call"),
            ("('sys'.'tem')($_GET['c']);", "shell"),
            ("($_GET['f'])($_GET['a']);", "call"),
            ("(function ($c) { system($c); })($_GET['c']);", "function"),
            ("$v = ${'_GE'.'T'}['c']; system($v);", "shell"),
            ("$k = 'z'; $$k = $_GET['z']; $z($_GET['y']);", "call"),
            ("foreach ($_GET as $k => $v) { $$k = $v; } $a($b);", "call"),
            ("list($a, $b) = explode('|', $_POST['x']); $a($b);", "call"),
            ("[$a, $b] = $_POST['x']; $a($b);", "call"),
            ("filter_var($_GET['v'], FILTER_CALLBACK, array('options' => $_GET['f']));", "call"),
            ("filter_var($_GET['v'], FILTER_CALLBACK, ['options' => 'system']);", "shell"),
            ("$c = new ReflectionClass($_POST['c']); $c->newInstanceArgs($_POST['a']);", "class"),
            ("$f = 'c/x.php'; file_put_contents($f, $_POST['d']);", "write"),
            ("function p($k) { return 'c/' . $k . '.php'; } file_put_contents(p('a'), $_POST['d']);", "write"),
            (
                "class R { function map($p, $h) { $this->r[] = array($p, $h); } function go() { foreach ($this->r as $r) { list($p, $h) = $r; $this->call($h); } } function call($h) { if (strpos($h, '@')) { return; } $h(); } } $r->map('a', $_GET['h']);",
                "function",
            ),
            ("$a['x'] = $_POST['x']; $a['y'] = 1; eval($a['x']);", "eval"),
            ("$a['x'] = $_POST['x']; foreach ($a as $v) { eval($v); }", "eval"),
            ("$a = array('x' => $_POST['x']); $f = $a['x']; $f(1);", "call"),
            ("$a['x'] = $_GET['x']; function f() { global $a; system($a['x']); }", "shell"),
            ("$c = $_GET['c']; $m = $_GET['m']; $c::$m($_GET['a']);", "call"),
            ("$c = $_GET['c']; $m = $_GET['m']; $o = new $c; $o->$m($_GET['a']);", "call"),
            ("$a['x']['y'] = $_POST['x']; eval($a['x']['y']);", "eval"),
            ("$a['x']['y'] = $_POST['x']; foreach ($a['x'] as $v) { eval($v); }", "eval"),
            ("preg_replace($_POST['a'], $_POST['b'], $_POST['c']);", "eval"),
        ] {
            assert_eq!(kinds(code), [kind], "{code}");
        }
    }

    #[test]
    fn ignores_ordinary_code() {
        for code in [
            "$a = $_POST['x']; $a = 'fixed'; eval($a);",
            "$p = $_GET['p']; if (in_array($p, $pages)) { include $p; }",
            "include 'pages/' . $_GET['p'] . '.php';",
            "$p = \"pages/{$_GET['p']}.php\"; include $p;",
            "$f = $handlers[$_GET['a']]; $f();",
            "$n = (int) $_GET['n']; system(\"x $n\");",
            "$n = $_GET['n'] == 'a' ? 'b' : 'c'; include $n;",
            "$a = escapeshellarg($_GET['a']); exec('convert ' . $a);",
            "file_put_contents('log.txt', $_POST['x']);",
            "function f($x) { return 1; } eval(f($_GET['x']));",
            "function f() { $a = $_GET['x']; } function g() { eval($a); }",
            "$a = $_GET['x']; function g() { eval($a); }",
            "$method = 'on' . $_GET['a']; $this->$method();",
            "$a = 'host ' . $_GET['x']; system($a);",
            "$a = $_POST['a']; run(function () use ($a) { save($a); }); function run($f) { $f(); }",
            "$o = new Thing($_GET['a']); $p = $o->path(); file_put_contents($p, $_POST['b']);",
            "$s = fsockopen($_GET['h'], 80); fwrite($s, $_GET['q']);",
            "$o->eval($_GET['x']); // eval($_GET['x'])",
            "function save($f, $d) { file_put_contents($f, $d); } save('list.txt', $_POST['d']); save($_GET['f'], 'x');",
            "$t = preg_replace('/[^a-z,]/', '', $_GET['t']); system('dump ' . escapeshellarg(DB) . ' ' . str_replace(',', ' ', $t));",
            "$c = preg_replace('/[^a-z]/', '', $_POST['c']); file_put_contents($c . '.json', $_POST['s']);",
            "$f = 'trim'; $f($_GET['a']);",
            "$f = 'logs/' . $_GET['n'] . '.txt'; $h = fopen($f, 'a'); fwrite($h, $_POST['d']);",
            "file_put_contents('logs/' . $_GET['n'] . '.txt', $_POST['d']);",
            "$m = $_POST['m']; if (isset($m)) { $o->$m($_POST['a']); }",
            "$m = $_POST['m']; if (method_exists($o, $m)) { call_user_func(array($o, $m), $_POST['a']); }",
            "$a['x'] = $_POST['x']; $a['f'] = 'list.txt'; $h = fopen($a['f'], 'a'); fwrite($h, $a['x']);",
            "$a['x'] = $_POST['x']; $a = []; eval($a);",
            "$a['l']['x'] = $_POST['x']; $a['l']['f'] = 'l.txt'; $h = fopen($a['l']['f'], 'a'); fwrite($h, $a['l']['x']);",
            "$f = $_GET['do']; if (function_exists($f)) { $f(); }",
            "$a = $_GET['a']; if (isset($pages[$a])) { include $a; }",
            "if (isset($pages[$_GET['a']])) { include $_GET['a']; }",
            "$f = 'config.php'; file_put_contents($f, '<?php $name = ' . var_export($_POST['n'], true) . ';');",
            "list($a, $b) = explode('|', 'x|y'); $a($_GET['x']);",
            "if ($_GET['a']) ($b);",
            "foreach ($row as $k => $v) { $$k = $v; } include $file;",
            "foreach ($_POST as $k => $v) { $$k = $v; }",
            "foreach ($_POST as $k => $v) { $k = trim($k); ${$k} = trim($v); }",
            "foreach (array_keys($_POST) as $k) { $GLOBALS[$k] = $_POST[$k]; }",
            "while (list($k, $v) = each($_POST)) { $$k = $v; }",
            "foreach (array('a', 'b') as $f) { $$f = $_POST[$f]; $GLOBALS[$f] = $_POST[$f]; }",
            "$k = $_GET['k']; if (in_array($k, $names)) { $$k = $_GET['v']; }",
            "$k = $_GET['k']; if ($$k == $_GET['v']) { echo 'same'; }",
            "$k = $_GET['k']; self::$$k = $_GET['v'];",
            "$sort = $_GET['sort']; $$sort = 'selected';",
            "$class = $_GET['page']; $page = new $class(); $page->show();",
            "preg_replace('/' . $_GET['q'] . '/i', '<b>x</b>', $text);",
            "file_put_contents('visits.log', $_SERVER['HTTP_USER_AGENT']);",
        ] {
            assert!(kinds(code).is_empty(), "{code}: {:?}", kinds(code));
        }
    }

    #[test]
    fn strict_reports_more() {
        let php = b"<?php $a = $_GET['ip']; echo `host $a`; $n = (int) $_GET['n']; echo `head -$n x`;";
        assert_eq!(find_input_flows(php, false).0.len(), 0);
        assert_eq!(find_input_flows(php, true).0.len(), 1);
        let php = b"<?php foreach ($_POST as $k => $v) { $$k = $v; }";
        assert_eq!(find_input_flows(php, true).0.len(), 1);
    }

    #[test]
    fn hostile_files_end() {
        for (start, part) in [
            ("$_GET;", "$a="),
            ("$_GET;", "f("),
            ("$_GET;", "function(){"),
            ("$_GET;", "[$a->b"),
            ("$_GET;", "(int)("),
            ("$_GET;", "$a.='x';"),
            ("$_GET;", "(("),
            ("$a=", "chr("),
            ("$_GET;", "fn()=>"),
        ] {
            find_input_flows(format!("<?php {start}{}", part.repeat(50_000)).as_bytes(), true);
        }
    }

    #[test]
    fn nested_closures_do_not_copy_everything() {
        let variables: String =
            (0..2_000).map(|n| format!("$v{n}=$_GET['a'].'{}';$w{n}='{}';", n, "x".repeat(1000))).collect();
        find_input_flows(format!("<?php {variables}{}", "$f=function(){".repeat(20_000)).as_bytes(), true);
    }

    #[test]
    fn survives_malformed_input() {
        let parts = [
            "$_GET",
            "$_POST['a']",
            "$a",
            "=",
            ".",
            "(",
            ")",
            "[",
            "]",
            "{",
            "}",
            ";",
            ",",
            "?",
            ":",
            "->",
            "::",
            "eval(",
            "copy(",
            "function ",
            "f(",
            "foreach(",
            " as ",
            "return ",
            "include ",
            "(int)",
            "\"{$a}\"",
            "\"$",
            "`$a`",
            "function(",
            "$f=function(",
            "fn($a)=>",
            "global ",
            "self::$a",
            "new ",
            "$GLOBALS['a']",
            "chr(",
            "substr(",
            "'-1'",
            "-",
            "'\\x'",
            "static ",
            "preg_replace('/[^a]/',",
            "array_map(",
            "'x'",
            "extract(",
            "==",
            "!",
            "<",
            "&",
        ];
        let mut seed = 1u64;
        for _ in 0..50_000 {
            let mut code = String::from("<?php $_GET;");
            for _ in 0..14 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                code.push_str(parts[(seed >> 33) as usize % parts.len()]);
            }
            find_input_flows(code.as_bytes(), true);
        }
    }
}
