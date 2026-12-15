# malscanit

Scans websites for PHP malware and web shells. It uses the signatures and options of
[php-malware-scanner](https://github.com/scr34m/php-malware-scanner), rewritten in
Rust because it reads files that attackers may have written.

## Use

```bash
malscanit -k -c -L /path/to/site             # only problems, with the reason and line
malscanit -k -c -L -s --strict --entropy --ast <site>  # every check, every match; more false alarms
malscanit -j 6.4.1 -k -w -c /path/to/blog    # skip unmodified WordPress core files
malscanit --json -k <site>                   # one JSON object per file
```

Only `.php` files are scanned by default. Malware also hides in other files, so for a
full check of a customer's site use:

```bash
malscanit -k -c -L -e php -e phtml -e php5 -e php7 -e phar -e inc -e ico -e htaccess -e ini /path/to/site
```

`malscanit --help` lists every option. It only reads the site and never changes it.

### Reading the results

| Status | Meaning |
| --- | --- |
| `OK` | No signature matched. This does not prove the file is safe. |
| `ER` with a rule | A signature matched. **Someone needs to look at the file:** legitimate code often matches too, so do not delete it on this alone. |
| `ER` with `(not scanned)` or `(not fully scanned)` | The file could not be read, was too large, or was too complex to check completely. Treat it as unknown, not clean. |
| `WL` | Identical to a known-good file. |

Exit status: `0` clean, `1` malware found, `2` error, or nothing found but some files
were not fully checked.

Files over 64 MB are not scanned; raise the limit with `--max-size`. On a busy server,
run it as `nice malscanit --jobs 2 ...`. Run it as a user with no more access than it needs.

## Build

Needs Rust 1.88+ and a C compiler. PCRE2 is built in, so nothing else has to be
installed here or on the server.

```bash
cargo build --release    # target/release/malscanit
cargo test
```

## Signatures

| File | Matching |
| --- | --- |
| `definitions/patterns_raw.txt` | exact text |
| `definitions/patterns_iraw.txt` | text, ignoring ASCII case |
| `definitions/patterns_re.txt` | PCRE2 regex, with PHP's `/im` flags |
| `definitions/patterns_extra_re.txt` | our own rules, same format; checked first |
| `definitions/noisy.txt` | rules from the files above that are used only with `--strict` |
| `base64_patterns/*.txt` | exact text, used only with `-b` |
| `whitelist.txt` | MD5 of known-good files |

One pattern per line. A line starting with `#` is a comment, shown by `-c` for the
patterns below it. Rebuild after editing, or load the files at run time with
`--rules-dir <dir>`. A php-malware-scanner checkout works as that directory.

Put new rules in `patterns_extra_re.txt`, so the other files can be updated from
php-malware-scanner. Each one needs a sample in `tests/signatures/malicious.txt`, and
`tests/signatures/benign.txt` holds ordinary code that must not match. Some techniques
are left out because normal sites use them too: `extract($_REQUEST)`, `unserialize` on a
cookie, hiding errors with `ini_set`, and redirects based on the referrer.

## Differences from php-malware-scanner

- It has about 50 extra rules.
- 19 original rules that mostly match ordinary code are off unless you pass `--strict`.
  Use it when you already suspect a site is infected.
- Files are scanned in parallel. Output order is always the same.
- `--ast` needs no PHP library. It works on tokens rather than a full parse tree, so
  results can differ in unusual code. It reports at most 1,000 hits per file.
- A regex that runs out of resources is retried on smaller pieces, and the file is never
  shown as `OK` if that fails. The original skips the rule silently, so padding can hide malware.
- A signature that won't compile is an error.
- The exit status reports the result. The original returns 0 even when it finds malware.
- `--base64` and `--follow-symlink` work in their long forms.
- `-L` reports line 1 as 1; the original prints 0.
- Paths can be files, and `-d` is optional.
- Symlink loops are detected when following links.
- Control characters in file names are escaped in the output.
- The combined whitelist is cached in `~/.cache/malscanit` (or `$XDG_CACHE_HOME`).

## Code

```
src/main.rs            options and exit status
src/scanner.rs         directory walk, threads, checks on each file
src/matcher.rs         literal, regex and entropy matching
src/php_structure.rs   --ast checks
src/rules.rs           signature files
src/whitelist.rs       MD5 lists and downloads
src/report.rs          text and JSON output
tests/cli.rs           end-to-end tests
tests/signatures.rs    checks our own rules against samples
tests/parity.sh        compares results with the PHP scanner
```

```bash
tests/parity.sh target/release/malscanit ../php-malware-scanner /path/to/code -s --entropy
```

## License

The signatures come from php-malware-scanner, whose README states GPL v3. See `LICENSE.txt`.
