#!/bin/sh
# Checks that somebody has read each change that upstream made to code that
# the fork has code of its own for.
#
# fork/counterparts lists upstream's files, each with the hash of the version
# last read. This compares the hashes with the same files in the commit that
# fork/upstream-base names, and fails when a file is another one there, or is
# gone. It does not look at the files in this branch: the fork changes some
# of them itself. FORK.md says what to do when this fails.
#
# Usage: fork/check-counterparts.sh [--fetch]
#
#   --fetch  fetch the base commit from upstream when the repository
#            does not have it, as in a shallow clone
#
# UPSTREAM_URL overrides where --fetch reads from.

set -eu

upstream_url=${UPSTREAM_URL:-https://github.com/sseemayer/keepass-rs.git}

fetch=no
for arg in "$@"; do
    case $arg in
        --fetch) fetch=yes ;;
        *)
            echo "usage: fork/check-counterparts.sh [--fetch]" >&2
            exit 2
            ;;
    esac
done

cd "$(git rev-parse --show-toplevel)"

base_file=fork/upstream-base
list=fork/counterparts

for file in "$base_file" "$list"; do
    if [ ! -f "$file" ]; then
        echo "check-counterparts: $file is missing" >&2
        exit 2
    fi
done

base=$(grep -v -e '^#' -e '^[[:space:]]*$' "$base_file" || true)
if ! printf '%s\n' "$base" | grep -q -x '[0-9a-f]\{40\}'; then
    echo "check-counterparts: $base_file must hold one full commit id" >&2
    exit 2
fi

if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    if [ "$fetch" = no ]; then
        echo "check-counterparts: upstream base $base is not in this repository" >&2
        echo "  run again with --fetch, or: git fetch $upstream_url $base" >&2
        exit 2
    fi
    # A depth on a complete repository would cut its history short.
    if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
        git fetch --quiet --no-tags --depth=1 "$upstream_url" "$base"
    else
        git fetch --quiet --no-tags "$upstream_url" "$base"
    fi
fi

status=0
files=0
seen=' '
number=0
while read -r hash path counterparts; do
    number=$((number + 1))
    case $hash in
        '' | '#'*) continue ;;
    esac
    if ! printf '%s\n' "$hash" | grep -q -x '[0-9a-f]\{40\}' || [ -z "$counterparts" ]; then
        echo "check-counterparts: $list line $number: want a full hash, upstream's file and its counterparts" >&2
        exit 2
    fi
    case $seen in
        *" $path "*)
            echo "check-counterparts: $list line $number: $path is listed twice" >&2
            exit 2
            ;;
    esac
    seen="$seen$path "
    files=$((files + 1))

    now=$(git ls-tree "$base" -- "$path" | awk '$2 == "blob" { print $3 }')
    [ "$now" = "$hash" ] && continue
    status=1
    if [ -z "$now" ]; then
        echo "FAIL: $path is not in upstream any more"
        echo "  last read: git show $hash"
    else
        echo "FAIL: upstream changed $path"
        echo "  read:      git diff $hash $now"
        echo "  new hash:  $now"
    fi
    echo "  see if it belongs here too: $counterparts"
done <"$list"

if [ "$files" -eq 0 ]; then
    echo "check-counterparts: $list lists no file" >&2
    exit 2
fi

if [ "$status" -ne 0 ]; then
    echo
    echo "FORK.md, \"Upstream code with a counterpart here\", says what to do."
else
    echo "Upstream's $files files with a counterpart here are as last read, at $base."
fi
exit "$status"
