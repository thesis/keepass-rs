#!/bin/sh
# Tests fork/check-counterparts.sh against small repositories made for the
# purpose: an "upstream" with two files, and a fork that has code of its own
# for one of them.
#
# Usage: fork/check-counterparts-test.sh

set -eu

check=$(cd "$(dirname "$0")" && pwd)/check-counterparts.sh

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
printf 'one\ntwo\n' >"$upstream/reader.txt"
printf 'one\ntwo\n' >"$upstream/other.txt"
git -C "$upstream" add .
git -C "$upstream" commit -q -m upstream
base=$(git -C "$upstream" rev-parse HEAD)
old=$(git -C "$upstream" rev-parse HEAD:reader.txt)

# Three later commits: one to a file without a counterpart, one to a file
# with one, and one that removes that file.
printf 'three\n' >>"$upstream/other.txt"
git -C "$upstream" commit -q -a -m "change the other file"
elsewhere=$(git -C "$upstream" rev-parse HEAD)
printf 'three\n' >>"$upstream/reader.txt"
git -C "$upstream" commit -q -a -m "change the reader"
changed=$(git -C "$upstream" rev-parse HEAD)
new=$(git -C "$upstream" rev-parse HEAD:reader.txt)
git -C "$upstream" rm -q reader.txt
git -C "$upstream" commit -q -m "remove the reader"
removed=$(git -C "$upstream" rev-parse HEAD)

git clone -q "$upstream" "$fork"
git -C "$fork" reset -q --hard "$base"
mkdir "$fork/fork"
printf '# the base\n%s\n' "$base" >"$fork/fork/upstream-base"
printf '# a comment\n\n%s  reader.txt  ours.txt\n' "$old" >"$fork/fork/counterparts"
printf 'ours\n' >"$fork/ours.txt"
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

move_base() {
    printf '%s\n' "$1" >"$fork/fork/upstream-base"
}

# expect STATUS PATTERN NAME [ARGS]: the check exits with STATUS and prints
# PATTERN.
expect() {
    want=$1
    pattern=$2
    name=$3
    shift 3
    got=0
    run_check "$@" || got=$?
    if [ "$got" -eq "$want" ] && grep -q -e "$pattern" "$work/out"; then
        echo "ok - $name"
    else
        failures=$((failures + 1))
        echo "not ok - $name (exit $got, wanted $want and: $pattern)"
        sed 's/^/    /' "$work/out"
    fi
    restore
}

expect 0 "1 files with a counterpart" "nothing changed"

printf 'a change of the fork\n' >>"$fork/reader.txt"
expect 0 "as last read" "the fork changes upstream's file itself"

printf 'a change of the fork\n' >>"$fork/ours.txt"
expect 0 "as last read" "the fork changes the counterpart"

move_base "$elsewhere"
expect 0 "as last read" "the base moves, and another file changed"

move_base "$changed"
expect 1 "FAIL: upstream changed reader.txt" "the base moves, and the file changed"

move_base "$changed"
expect 1 "git diff $old $new" "a failure says how to read the change"

move_base "$changed"
expect 1 "belongs here too: ours.txt" "a failure names the counterpart"

move_base "$changed"
printf '%s  reader.txt  ours.txt\n' "$new" >"$fork/fork/counterparts"
expect 0 "as last read" "the base moves, and the list has the new hash"

printf '%s  reader.txt  ours.txt\n' "$new" >"$fork/fork/counterparts"
expect 1 "FAIL: upstream changed reader.txt" "the list has a hash that the base does not"

move_base "$removed"
expect 1 "reader.txt is not in upstream any more" "the base moves, and the file is gone"

printf '%.7s  reader.txt  ours.txt\n' "$old" >"$fork/fork/counterparts"
expect 2 "line 1: want a full hash" "a short hash"

printf '%s  reader.txt\n' "$old" >"$fork/fork/counterparts"
expect 2 "line 1: want a full hash" "a line without a counterpart"

printf '%s  reader.txt  ours.txt\n' "$old" >>"$fork/fork/counterparts"
expect 2 "listed twice" "a file that is listed twice"

printf '# nothing\n' >"$fork/fork/counterparts"
expect 2 "lists no file" "an empty list"

rm "$fork/fork/counterparts"
expect 2 "counterparts is missing" "no list"

move_base main
expect 2 "one full commit id" "a base that is not a commit id"

expect 2 "usage:" "an unknown option" --other

# A shallow clone, which has neither the base nor its files.
git clone -q --depth=1 "file://$fork" "$work/shallow"
fork=$work/shallow
export UPSTREAM_URL="file://$upstream"
expect 2 "is not in this repository" "a shallow clone without --fetch"
expect 0 "as last read" "a shallow clone with --fetch" --fetch

if [ "$failures" -ne 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
