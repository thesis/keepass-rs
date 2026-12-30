#!/bin/sh
# Checks that the fork differs from upstream only where fork/interfaces says.
#
# Compares the working tree with the commit in fork/upstream-base and
# fails when:
#   * a file differs from upstream and is not in fork/interfaces,
#   * a file in fork/interfaces changes more lines than its budget,
#   * a file in fork/interfaces no longer differs from upstream,
#   * fork/upstream-base names a commit that HEAD has not merged.
# Then prints the size of the divergence, by group and in total.
#
# Usage: fork/check-interfaces.sh [--fetch]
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
            echo "usage: fork/check-interfaces.sh [--fetch]" >&2
            exit 2
            ;;
    esac
done

cd "$(git rev-parse --show-toplevel)"

base_file=fork/upstream-base
interfaces_file=fork/interfaces

for file in "$base_file" "$interfaces_file"; do
    if [ ! -f "$file" ]; then
        echo "check-interfaces: $file is missing" >&2
        exit 2
    fi
done

base=$(grep -v -e '^#' -e '^[[:space:]]*$' "$base_file" || true)
if ! printf '%s\n' "$base" | grep -q -x '[0-9a-f]\{40\}'; then
    echo "check-interfaces: $base_file must hold one full commit id" >&2
    exit 2
fi

shallow=$(git rev-parse --is-shallow-repository)

if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    if [ "$fetch" = no ]; then
        echo "check-interfaces: upstream base $base is not in this repository" >&2
        echo "  run again with --fetch, or: git fetch $upstream_url $base" >&2
        exit 2
    fi
    # A depth on a complete repository would cut its history short.
    if [ "$shallow" = true ]; then
        git fetch --quiet --no-tags --depth=1 "$upstream_url" "$base"
    else
        git fetch --quiet --no-tags "$upstream_url" "$base"
    fi
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

status=0

# A shallow clone cannot answer this, so only a complete one is asked.
if [ "$shallow" = true ]; then
    echo "note: shallow clone, not checking that HEAD has merged the base"
elif ! git merge-base --is-ancestor "$base" HEAD; then
    echo "FAIL: HEAD has not merged the upstream base $base"
    status=1
fi

git ls-tree -r --name-only "$base" >"$tmp/upstream-files"

# Tracked files as they are in the working tree, then untracked ones,
# which count as added in full.
git -c core.quotePath=false diff --numstat --no-renames "$base" -- >"$tmp/diff"
git -c core.quotePath=false ls-files --others --exclude-standard |
    while IFS= read -r path; do
        lines=$(wc -l <"$path")
        printf '%s\t0\t%s\n' "$((lines))" "$path"
    done >>"$tmp/diff"

awk -v base="$base" '
function fail(message) {
    print "FAIL: " message
    failed = 1
}

mode == "upstream" {
    upstream[$0] = 1
    next
}

mode == "interfaces" {
    if ($0 ~ /^[ \t]*$/) next
    if ($0 ~ /^## /) {
        group = substr($0, 4)
        if (!(group in group_seen)) {
            group_seen[group] = 1
            groups[++group_count] = group
        }
        next
    }
    if ($0 ~ /^#/) next
    where = "fork/interfaces line " FNR
    if (NF < 3) {
        fail(where ": want a budget, a path and a reason")
        next
    }
    if ($1 !~ /^([0-9]+|fork-only|binary)$/) {
        fail(where ": the budget is a number, fork-only or binary")
        next
    }
    if ($2 in budget) {
        fail(where ": " $2 " is listed twice")
        next
    }
    if (group == "") {
        fail(where ": " $2 " comes before any \"## group\" line")
        next
    }
    budget[$2] = $1
    group_of[$2] = group
    listed[++listed_count] = $2
    next
}

mode == "diff" {
    added = $1
    removed = $2
    path = $3
    for (i = 4; i <= NF; i++) path = path "\t" $i
    differs[path] = 1

    binary = (added == "-")
    lines = binary ? 0 : added + removed

    if (!(path in budget)) {
        fail(path " differs from upstream (+" added " -" removed \
            ") and is not in fork/interfaces")
        unlisted_files++
        unlisted_lines += lines
        next
    }

    allowed = budget[path]
    if (allowed == "fork-only") {
        if (path in upstream)
            fail(path " is listed fork-only, but upstream has it: give it a budget")
        fork_files++
        fork_lines += lines
        group_fork_files[group_of[path]]++
        group_fork_lines[group_of[path]] += lines
        next
    }

    if (!(path in upstream))
        fail(path " has a budget, but upstream does not have it: list it fork-only")
    else if (binary && allowed != "binary")
        fail(path " is a binary file that differs: its budget must be binary")
    else if (!binary && allowed == "binary")
        fail(path " is listed binary, but is text: give it a number")
    else if (lines > allowed)
        fail(path " changes " lines " lines (+" added " -" removed \
            "), over its budget of " allowed)

    interface_files++
    interface_added += added
    interface_removed += removed
    if (allowed != "binary") interface_budget += allowed
    group_interface_files[group_of[path]]++
    group_interface_lines[group_of[path]] += lines
}

END {
    for (i = 1; i <= listed_count; i++) {
        path = listed[i]
        if (!(path in differs))
            fail(path " is in fork/interfaces but no longer differs from upstream: remove its line")
    }

    print ""
    print "Divergence from upstream " substr(base, 1, 12) ", lines added plus removed:"
    print ""
    printf "  %-44s %15s %15s\n", "", "upstream files", "fork-only files"
    for (i = 1; i <= group_count; i++) {
        group = groups[i]
        printf "  %-44s %6d in %-5d %6d in %-5d\n", group, \
            group_interface_lines[group], group_interface_files[group], \
            group_fork_lines[group], group_fork_files[group]
    }
    print ""
    printf "  upstream files changed: %d files, +%d -%d, %d lines of %d budgeted\n", \
        interface_files, interface_added, interface_removed, interface_added + interface_removed, interface_budget
    printf "  fork-only files:        %d files, %d lines\n", fork_files, fork_lines
    if (unlisted_files)
        printf "  not in fork/interfaces:      %d files, %d lines\n", \
            unlisted_files, unlisted_lines

    exit failed
}
' mode=upstream "$tmp/upstream-files" \
    mode=interfaces "$interfaces_file" \
    FS='\t' mode=diff "$tmp/diff" || status=1

if [ "$status" -ne 0 ]; then
    echo ""
    echo "check-interfaces: failed. FORK.md says how to change fork/interfaces."
fi
exit "$status"
