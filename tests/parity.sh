#!/bin/sh
# Compares malscanit with the original PHP scanner on real code.
# Usage: parity.sh <malscanit> <php-malware-scanner dir> <dir to scan> [scan flags...]
set -u
bin=$1 php_dir=$2 target=$3
shift 3
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
fmt='%S %M %F %P %C'
php -d memory_limit=-1 "$php_dir/scan.php" -d "$target" --disable-stats -o "$fmt" "$@" 2>/dev/null | LC_ALL=C sort > "$tmp/php"
"$bin" --rules-dir "$php_dir" -d "$target" --disable-stats -o "$fmt" "$@" | LC_ALL=C sort > "$tmp/cpp"
echo "lines: php $(wc -l < "$tmp/php"), malscanit $(wc -l < "$tmp/cpp")"
if diff "$tmp/php" "$tmp/cpp" > "$tmp/diff"; then echo identical; else head -${LINES_SHOWN:-20} "$tmp/diff" | cut -c1-300; exit 1; fi
