#!/usr/bin/env bash
# Prints the Homebrew formula for a release (Formula/voidwire.rb in the
# taha-svc/homebrew-voidwire tap):
#   scripts/homebrew-formula.sh <version> <path to SHA256SUMS>
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <version> <path to SHA256SUMS>" >&2
  exit 2
fi
version=$1
sums=$2
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "$0: $version isn't a version like 0.2.0" >&2
  exit 1
fi
if [[ ! -r $sums ]]; then
  echo "$0: can't read $sums" >&2
  exit 1
fi

base="https://github.com/taha-svc/voidwire/releases/download/v$version"

# Prints the url and sha256 lines for one target's tarball.
asset() {
  local name="voidwire-$version-$1.tar.gz" sha
  # sha256sum lines are "<hex>  <name>", or "<hex> *<name>" in binary mode.
  sha=$(awk -v name="$name" '$2 == name || $2 == "*" name { print $1; exit }' "$sums")
  if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
    echo "$0: $sums has no checksum for $name" >&2
    exit 1
  fi
  printf '      url "%s/%s"\n      sha256 "%s"\n' "$base" "$name" "$sha"
}

# Run each lookup on its own so a missing checksum stops the script.
mac_arm=$(asset aarch64-apple-darwin)
mac_intel=$(asset x86_64-apple-darwin)
linux_arm=$(asset aarch64-unknown-linux-musl)
linux_intel=$(asset x86_64-unknown-linux-musl)

cat <<EOF
class Voidwire < Formula
  desc "End-to-end encrypted access to any TCP port behind NAT"
  homepage "https://github.com/taha-svc/voidwire"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
$mac_arm
    end
    on_intel do
$mac_intel
    end
  end

  on_linux do
    on_arm do
$linux_arm
    end
    on_intel do
$linux_intel
    end
  end

  def install
    bin.install "voidwire", "vw"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/voidwire --version")
  end
end
EOF
