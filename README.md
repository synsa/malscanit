# malscanit

Scans websites for PHP malware and web shells. It works on any PHP site, whether custom
code, a framework or a CMS. It uses the signatures and options of
[php-malware-scanner](https://github.com/scr34m/php-malware-scanner), rewritten in
Rust because it reads files that attackers may have written.

## Use

```bash
malscanit --site /path/to/site            # full check of a customer's website
malscanit --site --strict /path/to/site   # when you already suspect it is infected
malscanit --site --json /path/to/site     # the same, one JSON object per file
malscanit --site --save /path/to/site     # save to scan_results-<date>.txt in this folder
malscanit --site --each /user/web         # every folder inside is a site of its own
```

`--site` scans every file type that can run or affect PHP, skips files known to be good
from open-source projects, and shows only problems, with the reason and line. It downloads
that list from scr34m.github.io. Without it, the scan still runs, with a warning and more
false alarms.

`--site` also follows visitor input through the code of each PHP file. It reports places
where what a visitor sends is run as code or a command, chooses what runs, or is saved as a
file they name, even if no signature knows the file. It only reads the files: nothing is
run, and the site does not have to be online. These results start with `[input:`. They can
also be security holes in ordinary code rather than malware. Either way, look at them.

`--site` also uses where a file is as evidence, whatever software the site uses. These
results start with `[place:`:

- PHP code in an `uploads` folder, or in a hidden folder such as `.fonts`. Some software
  does this, so look before deleting. Folders of common developer tools are left out.
- PHP in or below a folder such as `images`, `css` or `fonts` that sends mail, runs commands
  or hides what it does. Scripts that only make a thumbnail or stylesheet are not reported,
  nor are folders that hold mostly code, whatever their name.
- PHP code hidden in a picture, font, sound, video or PDF. Only the first and last 64 KB of
  each are read.
- `.css` and `.js` files that start with PHP code, if it does something unusual, and web
  server settings (`.htaccess`) disguised as a picture, stylesheet or script. PHP further
  down in a `.css` or `.js` file is not looked for.

When another check finds something in such a place, the reason says where the file is.

If the site contains WordPress, `--site` also compares it with the official files from
api.wordpress.org. It reports core files that were changed, and code in `wp-admin` or
`wp-includes` that is not part of WordPress. This can find malware that no signature
knows, but can also report files left over from an old version. Other sites are unaffected.

`--save` writes the results to a file instead of the screen, and `--save=name.txt` chooses
the name. `--save=/some/folder` saves there as `scan_results-<site>-<date>.txt`; the folder
must exist. It replaces an earlier file of that name. Paths are shown as they are, without
the `{}` that php-malware-scanner puts around them.

Use `--each` for a folder that holds several sites, such as `/user/web`. Every folder
directly inside is scanned as a site of its own, and then whatever else is there, such as
loose files and hidden folders. The worst site comes first, each under a `# SITE #` line
with its totals. With `--save`, each site's report goes in that site's folder, or with
`--save=/some/folder` all of them go there, and the screen shows one line for each. With `--json`, each object says its `site`. Links to folders are
not followed, and a warning names them.

Do not use `--each` for a `public_html` that is a site itself with others inside it. Scan
that as one site: `malscanit --site public_html`.

Without `--site`, only `.php` files are scanned and every file is listed, as in
php-malware-scanner:

```bash
malscanit -k -c -L /path/to/code                    # only problems, with the reason and line
malscanit -k -c -s --strict --entropy --ast <path>  # every check, every match
```

`malscanit --help` lists every option. Scanning only reads the site
and never changes it; only `quarantine`, below, does.

### Reading the results

With `--site`, each file is rated from everything found in it, and the worst come first:

| Rating | Meaning |
| --- | --- |
| `HIGH` | Very likely malware. |
| `MEDIUM` | Could be malware, a security hole or unusual software. Look at it. |
| `LOW` | One weak sign, which ordinary code often has too. Look at these last. |

Different signs in one file add up, and so do a bad place and a file that is not part of the
official WordPress. The rating is a guide to what to look at first: malware can be `LOW`,
and a `HIGH` file still needs a look before it is deleted. The line shows the strongest
reasons and how many more there are; `-s` shows them all. With `--json` the rating is in `severity`,
and files stay in folder order.

Without `--site`:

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

### Moving files out of a site

On Linux and macOS, `quarantine` moves files out of a web folder and can put them back. It
never deletes a file. Scanning and moving are separate steps, with a list to read in between:

```bash
malscanit quarantine list --each /user/web list.tsv     # scan as --site does; changes nothing
nano list.tsv                                           # a line that starts with # is left alone
malscanit quarantine move /user/web list.tsv /backups/quarantine
malscanit quarantine undo /user/web /backups/quarantine [FILE]
```

Leave out `--each` if the folder is one site. `HIGH` files are on in the list, and `MEDIUM`
and `LOW` ones are off: remove the `#` to move one too. `--like FILE` also lists every file
identical to one that you know is bad. `REPLACE` marks files that the site may need, such as
`index.php`: if it uses them, put back clean copies after the move.

Block visitors before the move if you can, or malware may create its files again. The
quarantine is a new folder outside the site, which only the user who ran the command can
open. It needs enough free space for the files. A file is skipped, with the reason, if it
changed after it was listed, or if it or its folder is now a link. `undo` never replaces a
file that is there now.

Exit status: `0` everything done, `2` something was skipped or went wrong.

## Build and install

`make help` lists every target. `malscanit --version` shows the version and git commit,
with `-dirty` if it was built with uncommitted changes.

### On the computer that will run it

Needs Rust 1.88+, a C compiler and make. It needs no container, and root only to install
these packages. On AlmaLinux 8, 9 or 10:

```bash
sudo dnf install gcc make cargo
make install
```

On other systems, get Rust from [rustup.rs](https://rustup.rs). On Windows, run make from
Git Bash or MSYS2, or use `cargo install --path .` instead.

`make install` puts the program in `~/.local/bin`, or in `%LOCALAPPDATA%\Programs\malscanit`
on Windows. To choose another folder, such as one that every user has in their `PATH`:

```bash
make build
sudo make install BINDIR=/usr/local/bin
```

### For other computers

These need podman or docker, except `make macos`, which needs a Mac. Programs go in `dist/`.

| Command | Result |
| --- | --- |
| `make linux` | Static programs for x86_64 and ARM. Copy one to any distribution and run it. |
| `make windows` | Program for x86_64 Windows |
| `make macos` | One program for Apple and Intel Macs |
| `make dist` | All of these, with checksums |
| `make image` | Container image |

```bash
podman run --rm -v /path/to/site:/site:ro malscanit --site /site
```

The program contains text from web shells, so antivirus software may flag it.

## Signatures

| File | Matching |
| --- | --- |
| `definitions/patterns_raw.txt` | exact text |
| `definitions/patterns_iraw.txt` | text, ignoring ASCII case |
| `definitions/patterns_re.txt` | PCRE2 regex, with PHP's `/im` flags |
| `definitions/patterns_extra_re.txt` | our own rules, same format; checked first |
| `definitions/descriptions.txt` | plain-language descriptions of the rules above, shown by `-c` |
| `definitions/noisy.txt` | rules from the files above that are used only with `--strict` |
| `base64_patterns/*.txt` | exact text, used only with `-b` |
| `whitelist.txt` | MD5 of known-good files |

One pattern per line. A line starting with `#` describes the patterns below it. Rebuild after editing, or load the files at run time with
`--rules-dir <dir>`. A php-malware-scanner checkout works as that directory.

Put new rules in `patterns_extra_re.txt`, so the other files can be updated from
php-malware-scanner. A note in brackets at the end of a
description, such as "(often harmless)", lowers the rating. Each one needs a sample in `tests/signatures/malicious.txt`, and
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
- The combined whitelist is cached in `~/.cache/malscanit` (or `$XDG_CACHE_HOME`, or `%LOCALAPPDATA%` on Windows).

## What following input does not find

- Input that passes from one file to another.
- Malware that does not wait for a visitor, such as code that only fetches a remote file.
- Input after a fixed start, such as `include "pages/$page"` or `` `host $ip` ``, because
  ordinary code does that too. `--strict` reports such commands, but not such includes.
- Input that chooses a method of one fixed object, unless you pass `--strict`.
- Input that reaches a function only through a list of functions, as in middleware.
- A loop that turns every form field into a variable, as old sites do, unless you pass
  `--strict`. What such variables are used for is followed.
- Uploads saved under the visitor's file name.
- Function names built in ways that need the code to run.

## Code

```
src/main.rs            options and exit status
src/scanner.rs         directory walk, threads, checks on each file
src/matcher.rs         literal, regex and entropy matching
src/php_structure.rs   --ast checks
src/flow.rs            --follow-input: from visitor input to where it is run
src/place.rs           --location: where a file is, as evidence
src/rules.rs           signature files
src/whitelist.rs       MD5 lists and downloads
src/report.rs          text and JSON output
src/platform.rs        differences between Unix and Windows
src/official.rs        comparison with a release's official files
src/severity.rs        --rate: combines what was found into a rating
src/quarantine.rs      quarantine: moves files out of a site, and back
src/site.rs            --site: file types, and finding WordPress
tests/cli.rs           end-to-end tests
tests/signatures.rs    checks our own rules against samples
tests/parity.sh        compares results with the PHP scanner
```

```bash
tests/parity.sh target/release/malscanit ../php-malware-scanner /path/to/code -s --entropy
```

## License

The signatures come from php-malware-scanner, whose README states GPL v3. See `LICENSE.txt`.
