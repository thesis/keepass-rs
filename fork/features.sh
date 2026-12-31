#!/bin/sh
# Prints every feature in Cargo.toml but `sealed`, for `cargo --features`.
# Cargo has `--all-features`, and no way to leave one out. A feature that
# upstream adds is in the list from the start.

set -eu

cd "$(dirname "$0")/.."
awk '
/^\[/ { on = ($0 == "[features]"); next }
on && /^[A-Za-z0-9_-]+ *=/ && $1 != "sealed" && $1 != "default" { list = list "," $1 }
END { if (list == "") exit 1; print substr(list, 2) }
' Cargo.toml
