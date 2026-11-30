#!/usr/bin/env bash
# Install or upgrade postmark2jmap from a GitHub release.
#   curl -fsSL https://raw.githubusercontent.com/btafoya/postmarkapp2jmapserver/main/install.sh | bash
#   ... | bash -s -- --version v0.2.0 --public-url https://mail.example.com
# Fresh host: runs `install --yes` with the other flags. Existing install: runs `upgrade --yes`, then `doctor`.
set -euo pipefail

REPO=${P2J_REPO:-btafoya/postmarkapp2jmapserver}
BIN=/usr/local/bin/postmark2jmap
version=latest
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --version) version=${2:?--version needs a value}; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done

case $(uname -m) in
  x86_64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

if [ "$version" = latest ]; then
  base=https://github.com/$REPO/releases/latest/download
  version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
  version=${version##*/}
else
  base=https://github.com/$REPO/releases/download/$version
fi
name=postmark2jmap-$version-$arch-linux-musl

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "fetching $name"
curl -fsSL -o "$tmp/$name" "$base/$name"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
(cd "$tmp" && grep -F " $name" SHA256SUMS | sha256sum -c -) || { echo "checksum failed; nothing installed" >&2; exit 1; }
chmod +x "$tmp/$name"

sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
if [ -x "$BIN" ]; then
  $sudo "$tmp/$name" upgrade --yes ${args[@]+"${args[@]}"}
  $sudo "$BIN" doctor || true
else
  $sudo "$tmp/$name" install --yes ${args[@]+"${args[@]}"}
  echo "next: sudo postmark2jmap doctor --offline; sudo systemctl enable --now postmark2jmap; sudo postmark2jmap init (needs a real terminal)"
fi
