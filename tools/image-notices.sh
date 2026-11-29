#!/bin/sh
# Writes the third-party licence notices of the postkeep binary for one build
# target. The image build runs it after `cargo build`, in the same step, so the
# registry cache is there and Cargo.lock is read as it is.
#
#   image-notices.sh <rust target> <output file>
#
# cargo-about reads each licence text from the crate's own source and never
# uses the network. The accepted licences are the `allow` list of deny.toml
# `[licenses]`, so a licence that list does not cover, or a crate with no
# determinable licence, fails the build instead of shipping an incomplete file.
# A crate that ships no licence file gets the licence's generic text.
set -eu

[ "$#" -eq 2 ] || { echo "usage: $0 <rust target> <output file>" >&2; exit 2; }
target=$1
out=$2
config=$(mktemp)
errors=$(mktemp)
trap 'rm -f "$config" "$errors"' EXIT

# MIT comes first, so a crate that offers MIT or Apache-2.0 is rendered from its
# MIT licence file where it ships one, which names its copyright holders.
allow=$({ echo '"MIT"'; sed -n '/^allow = \[/,/^\]/p' deny.toml | sed 's/#.*//' | grep -o '"[^"]*"' | grep -vx '"MIT"'; } | paste -sd, -)
[ "$allow" != '"MIT"' ] || { echo "no licences found in deny.toml [licenses] allow" >&2; exit 1; }
cat > "$config" <<TOML
accepted = [$allow]
targets = ["$target"]
ignore-build-dependencies = true
ignore-dev-dependencies = true
private = { ignore = true }
TOML
cat tools/licence-clarify.toml >> "$config"

# cargo-about reads the metadata of every platform, so fetch all crates.
cargo fetch --locked
# cargo-about only warns, and exits 0, when a clarified file's checksum no longer
# matches, so any message on stderr fails the build.
status=0
cargo about generate --frozen --fail --config "$config" \
  --manifest-path crates/server/Cargo.toml --output-file "$out" \
  tools/licence-notices.hbs 2> "$errors" || status=$?
cat "$errors" >&2
[ "$status" -eq 0 ] && [ ! -s "$errors" ] || { echo "cargo-about failed or reported problems" >&2; exit 1; }
