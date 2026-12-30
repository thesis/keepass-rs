#!/bin/sh
# Tests fork/check-interfaces.sh against small repositories made for the
# purpose: an "upstream" and a fork of it with one interface and one
# fork-only file. Each case changes the fork, runs the check and puts
# the fork back.
#
# Usage: fork/check-interfaces-test.sh

set -eu

check=$(cd "$(dirname "$0")" && pwd)/check-interfaces.sh

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

# Nothing from the caller's git configuration reaches these repositories.
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

upstream=$work/upstream
fork=$work/fork

git init -q "$upstream"
git -C "$upstream" config uploadpack.allowAnySHA1InWant true
printf 'one\ntwo\nthree\n' >"$upstream/changed.txt"
printf 'one\ntwo\nthree\n' >"$upstream/untouched.txt"
git -C "$upstream" add .
git -C "$upstream" commit -q -m upstream
base=$(git -C "$upstream" rev-parse HEAD)

# A later upstream commit, which the fork does not merge.
printf 'four\n' >>"$upstream/untouched.txt"
git -C "$upstream" commit -q -a -m "upstream moves"
unmerged=$(git -C "$upstream" rev-parse HEAD)

git clone -q "$upstream" "$fork"
git -C "$fork" reset -q --hard "$base"
mkdir "$fork/fork"
printf '# the base\n%s\n' "$base" >"$fork/fork/upstream-base"
cat >"$fork/fork/interfaces" <<'EOF'
# a comment

## Changes
4          changed.txt        two lines replaced
fork-only  added.txt          a file of the fork

## Tracking
fork-only  fork/upstream-base the base
fork-only  fork/interfaces    the list
EOF
printf 'one\n2\n3\n' >"$fork/changed.txt"
printf 'new\n' >"$fork/added.txt"
git -C "$fork" add .
git -C "$fork" commit -q -m fork

failures=0

run_check() {
    (cd "$fork" && sh "$check" "$@") >"$work/out" 2>&1
}

restore() {
    git -C "$fork" reset -q --hard
    git -C "$fork" clean -q -f -d
}

fail() {
    failures=$((failures + 1))
    echo "not ok - $1"
    sed 's/^/    /' "$work/out"
}

# passes NAME [ARGS]: the check succeeds and prints PATTERN.
passes() {
    name=$1
    pattern=$2
    shift 2
    if run_check "$@" && grep -q -e "$pattern" "$work/out"; then
        echo "ok - $name"
    else
        fail "$name"
    fi
    restore
}

# refuses NAME STATUS PATTERN [ARGS]: the check exits STATUS and prints
# PATTERN.
refuses() {
    name=$1
    want=$2
    pattern=$3
    shift 3
    got=0
    run_check "$@" || got=$?
    if [ "$got" -eq "$want" ] && grep -q -e "$pattern" "$work/out"; then
        echo "ok - $name"
    else
        fail "$name (exit $got, want $want and \"$pattern\")"
    fi
    restore
}

passes "a fork inside its interfaces" \
    "upstream files changed: 1 files, +2 -2, 4 lines of 4 budgeted"

printf 'more\n' >>"$fork/untouched.txt"
refuses "an upstream file changed outside the list" 1 \
    "FAIL: untouched.txt differs from upstream (+1 -0) and is not in fork/interfaces"

printf 'more\n' >"$fork/stray.txt"
refuses "a new file outside the list" 1 \
    "FAIL: stray.txt differs from upstream (+1 -0) and is not in fork/interfaces"

printf 'more\n' >>"$fork/changed.txt"
refuses "an interface over its budget" 1 \
    "FAIL: changed.txt changes 5 lines (+3 -2), over its budget of 4"

git -C "$fork" checkout -q "$base" -- changed.txt
refuses "an interface that no longer differs" 1 \
    "FAIL: changed.txt is in fork/interfaces but no longer differs from upstream"

sed 's/^4 /fork-only /' "$fork/fork/interfaces" >"$work/interfaces"
cp "$work/interfaces" "$fork/fork/interfaces"
refuses "an upstream file listed fork-only" 1 \
    "FAIL: changed.txt is listed fork-only, but upstream has it"

sed 's/^fork-only  added.txt/9 added.txt/' "$fork/fork/interfaces" >"$work/interfaces"
cp "$work/interfaces" "$fork/fork/interfaces"
refuses "a fork-only file with a budget" 1 \
    "FAIL: added.txt has a budget, but upstream does not have it"

printf '3 untouched.txt\n' >>"$fork/fork/interfaces"
refuses "a line with no reason" 1 \
    "FAIL: fork/interfaces line 10: want a budget, a path and a reason"

printf 'fork-only added.txt again\n' >>"$fork/fork/interfaces"
refuses "a file listed twice" 1 \
    "FAIL: fork/interfaces line 10: added.txt is listed twice"

printf '%s\n' "$unmerged" >"$fork/fork/upstream-base"
refuses "a base the fork has not merged" 1 \
    "FAIL: HEAD has not merged the upstream base $unmerged"

printf 'master\n' >"$fork/fork/upstream-base"
refuses "a base that is not a commit id" 2 \
    "fork/upstream-base must hold one full commit id"

# A shallow clone has the fork's newest commit and nothing of upstream.
shallow=$work/shallow
git clone -q --depth=1 "file://$fork" "$shallow"
fork=$shallow

refuses "a shallow clone without the base" 2 \
    "upstream base $base is not in this repository"

UPSTREAM_URL="file://$upstream" passes "a shallow clone that fetches the base" \
    "upstream files changed: 1 files, +2 -2, 4 lines of 4 budgeted" --fetch

if [ "$failures" -ne 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
