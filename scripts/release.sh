#!/usr/bin/env bash
# usage: scripts/release.sh X.Y.Z   — bump, test, commit, tag. You push: git push origin main vX.Y.Z
set -euo pipefail
v=${1:?usage: release.sh X.Y.Z}
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be X.Y.Z" >&2; exit 1; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "working tree has uncommitted changes" >&2; exit 1; }
sed -i "0,/^version = \".*\"/s//version = \"$v\"/" Cargo.toml
cargo fmt --check
cargo test
git add Cargo.toml Cargo.lock
git commit -m "Release v$v"
git tag "v$v"
echo "tagged v$v; push with: git push origin main v$v"
