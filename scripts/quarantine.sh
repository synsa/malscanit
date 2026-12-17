#!/bin/bash
# Moves files that malscanit reported out of a web folder. Nothing is deleted.
set -u -o pipefail
export LC_ALL=C

usage() {
    cat <<'E'
Moves files that malscanit reported out of a web folder. Nothing is deleted.

  1. quarantine.sh list WEB REPORTS LIST [--like FILE]...
     Only writes LIST: what would move. REPORTS is a folder of reports that
     malscanit --site saved. --like adds every file identical to FILE, for files
     that you know are bad but that no report names.
     Read LIST and edit it: a line that starts with # is left alone. HIGH files are
     on; MEDIUM and LOW ones start with #, so remove the # to include them.

  2. quarantine.sh move WEB LIST QUARANTINE
     Moves what LIST says. Skips files that changed since step 1.

  quarantine.sh undo WEB QUARANTINE [FILE]
     Puts everything back, or only FILE. Never replaces a file that is there now.

Needs to run as root, or as the owner of the files.
E
    exit 2
}
die() { echo "Error: $*" >&2; exit 2; }
warn() { echo "Warning: $*" >&2; }
folder() { realpath -e -- "$1" 2>/dev/null || die "no such folder: $1"; }
hash_of() { sha256sum < "$1" | cut -d' ' -f1; }

# Goes to the folder of $1, a path in the web folder, and refuses if a link leads
# elsewhere. Working from inside it means that swapping it for a link later has no effect.
enter() {
    local rest=${1#"$web"/}
    [[ $1 == "$web"/* && /$rest/ != */../* && /$rest/ != */./* ]] || { warn "not in the web folder, left alone: $1"; return 1; }
    local want=$real_web
    [[ $rest == */* ]] && want=$real_web/${rest%/*}
    cd -P -- "$want" 2>/dev/null && [[ $(pwd -P) == "$want" ]] || { warn "gone, or behind a link, left alone: $1"; return 1; }
}

# Files that the site needs a clean copy of.
needs_copy() { # path, reason
    local dir=${1%/*} name=${1##*/}
    case $name in .htaccess | index.* | wp-config.php) return 0 ;; esac
    [[ $2 == *"Differs from the official"* ]] && return 0
    [[ $name == wp-*.php && -e $dir/wp-load.php ]]
}

add() { # rating, path, reason
    local off='' note=-
    [[ -z ${seen[$2]+x} ]] || return 0
    seen[$2]=1
    if [[ $2 == *[$'\t\r\n\\']* || ! -f $2 || -L $2 ]] || ! (enter "$2"); then
        warn "could not be listed, check it by hand: $2"
        return 0
    fi
    [[ $1 == MEDIUM || $1 == LOW ]] && off='#'
    needs_copy "$2" "$3" && note=REPLACE
    printf '%s%s\t%s\t%s\t%s\t%s\n' "$off" "$1" "$note" "$(hash_of "$2")" "$2" "$3" >&3
    count[$1]=$((${count[$1]:-0} + 1))
    [[ $note == - ]] || copies=$((copies + 1))
}

list() {
    [[ $# -ge 3 ]] || usage
    web=${1%/} real_web=$(folder "$1") || exit 2
    local reports=$2 out=$3 report line path rest known known_hash size
    shift 3
    [[ -d $reports ]] || die "no such folder: $reports"
    [[ -e $out || -L $out ]] && die "$out exists already"
    declare -A seen=() count=()
    local copies=0
    set -C
    exec 3> "$out" || exit 2
    set +C
    printf '# rating\twhat the site needs\tsha256\tfile\treason\n' >&3
    shopt -s nullglob
    for report in "$reports"/*.txt; do
        while IFS= read -r line; do
            [[ $line =~ ^#\ (HIGH|MEDIUM|LOW)\ #\  ]] || continue
            local rating=${BASH_REMATCH[1]}
            rest=${line#"# $rating # "}
            path=${rest%%" # "*}
            rest=${rest#"$path # "}
            # A name with " # " in it could pass for another file's.
            if [[ $rest == *" # "* && ! ${rest#*" # "} =~ ^[0-9]+$ ]]; then
                warn "unclear line, check it by hand: $line"
                continue
            fi
            [[ $path == "$web"/* ]] || { warn "not in $web: $path"; continue; }
            add "$rating" "$path" "$rest"
        done < "$report"
    done
    while [[ $# -gt 0 ]]; do
        [[ $1 == --like && $# -ge 2 ]] || usage
        known=$(realpath -e -- "$2") || die "no such file: $2"
        size=$(stat -c %s -- "$known")
        [[ $size -gt 0 ]] || die "$2 is empty"
        known_hash=$(hash_of "$known")
        while IFS= read -r -d '' path; do
            [[ $(hash_of "$path") == "$known_hash" ]] && add SAME "$path" "Identical to $2"
        done < <(find "$web/" -type f -size "${size}c" -print0 | sort -z)
        shift 2
    done
    exec 3>&-
    echo "On the list: ${count[HIGH]:-0} high, ${count[SAME]:-0} identical to a file you named."
    echo "Left alone unless you remove the #: ${count[MEDIUM]:-0} medium, ${count[LOW]:-0} low."
    echo "$copies of all these are marked REPLACE: put a clean copy there afterwards if the site uses it."
    echo "Nothing was moved. Read and edit $out, then run: move"
}

move() {
    [[ $# -eq 3 ]] || usage
    web=${1%/} real_web=$(folder "$1") || exit 2
    local list=$2 rating note hash path reason q moved=0 failed=0 owner
    [[ -f $list ]] || die "no such file: $list"
    [[ $(realpath -m -- "$3")/ != "$real_web"/* ]] || die "the quarantine must be outside the web folder"
    while IFS= read -r owner; do
        if [[ $owner != root ]] && pgrep -u "$owner" > /dev/null 2>&1; then
            warn "$owner still has programs running here. If visitors can still reach the sites, malware can come back."
        fi
    done < <(while IFS=$'\t' read -r rating _ _ path _; do
        [[ -z $rating || $rating == \#* ]] || stat -c %U -- "$path" 2>/dev/null
    done < "$list" | sort -u)
    umask 077
    mkdir -- "$3" || die "use a new folder for the quarantine"
    q=$(folder "$3") || exit 2
    while IFS=$'\t' read -r rating note hash path reason; do
        [[ -z $rating || $rating == \#* ]] && continue
        if [[ ! $hash =~ ^[0-9a-f]{64}$ || -z $path ]]; then
            warn "damaged line, skipped: $path"
            failed=$((failed + 1))
            continue
        fi
        if (
            name=${path##*/} to=$q/files/${path#"$web"/}
            enter "$path" || exit 1
            [[ -f ./$name && ! -L ./$name ]] || { warn "gone, or a link now, skipped: $path"; exit 1; }
            [[ $(hash_of "./$name") == "$hash" ]] || { warn "changed since it was listed, skipped: $path"; exit 1; }
            [[ ! -e $to ]] || { warn "listed twice, skipped: $path"; exit 1; }
            mkdir -p -- "${to%/*}" && mv -n -- "./$name" "$to" && [[ ! -e ./$name ]] || { warn "could not be moved: $path"; exit 1; }
            [[ -f $to && ! -L $to && $(hash_of "$to") == "$hash" ]] || warn "changed while it was moved: $path"
        ); then
            moved=$((moved + 1))
            printf '%s\t%s\t%s\t%s\t%s\n' "$rating" "$note" "$hash" "$path" "$reason" >> "$q/moved.tsv"
        else
            failed=$((failed + 1))
        fi
    done < "$list"
    echo "$moved files moved to $q, $failed skipped."
    if [[ -f $q/moved.tsv ]] && grep -q $'^[A-Z]*\tREPLACE\t' "$q/moved.tsv"; then
        echo "The sites may need clean copies of these:"
        awk -F'\t' '$2 == "REPLACE" { print "  " $4 }' "$q/moved.tsv"
    fi
    [[ $failed -eq 0 ]]
}

undo() {
    [[ $# -eq 2 || $# -eq 3 ]] || usage
    web=${1%/} real_web=$(folder "$1") || exit 2
    local q only=${3:-} path back=0 failed=0
    q=$(folder "$2") || exit 2
    [[ -f $q/moved.tsv ]] || die "$2 has no moved.tsv"
    while IFS=$'\t' read -r _ _ _ path _; do
        [[ -z $only || $path == "$only" ]] || continue
        if (
            name=${path##*/} from=$q/files/${path#"$web"/}
            [[ -f $from ]] || { warn "not in the quarantine: $path"; exit 1; }
            enter "$path" || exit 1
            [[ ! -e ./$name && ! -L ./$name ]] || { warn "another file is there now: $path"; exit 1; }
            mv -n -- "$from" "./$name" && [[ ! -e $from ]]
        ); then back=$((back + 1)); else failed=$((failed + 1)); fi
    done < "$q/moved.tsv"
    echo "$back files put back, $failed not."
    [[ $failed -eq 0 && $back -gt 0 ]]
}

command=${1:-}
[[ $# -gt 0 ]] && shift
case $command in
    list) list "$@" ;;
    move) move "$@" ;;
    undo) undo "$@" ;;
    *) usage ;;
esac
