#!/usr/bin/env bash
# Test for homebrew-formula.sh: feeds it a sample SHA256SUMS and compares the
# formula with the expected one. Checks the Ruby syntax too when ruby is
# installed. Run with: bash scripts/homebrew-formula.test.sh
set -euo pipefail

script="$(dirname "$0")/homebrew-formula.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

a=$(printf 'a%.0s' {1..64})
b=$(printf 'b%.0s' {1..64})
c=$(printf 'c%.0s' {1..64})
d=$(printf 'd%.0s' {1..64})
cat >"$work/SHA256SUMS" <<EOF
$a  voidwire-1.2.3-aarch64-apple-darwin.tar.gz
$b  voidwire-1.2.3-aarch64-unknown-linux-musl.tar.gz
$c  voidwire-1.2.3-x86_64-apple-darwin.tar.gz
$d *voidwire-1.2.3-x86_64-unknown-linux-musl.tar.gz
EOF

url=https://github.com/taha-svc/voidwire/releases/download/v1.2.3
cat >"$work/expected.rb" <<EOF
class Voidwire < Formula
  desc "End-to-end encrypted access to any TCP port behind NAT"
  homepage "https://github.com/taha-svc/voidwire"
  version "1.2.3"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$url/voidwire-1.2.3-aarch64-apple-darwin.tar.gz"
      sha256 "$a"
    end
    on_intel do
      url "$url/voidwire-1.2.3-x86_64-apple-darwin.tar.gz"
      sha256 "$c"
    end
  end

  on_linux do
    on_arm do
      url "$url/voidwire-1.2.3-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$b"
    end
    on_intel do
      url "$url/voidwire-1.2.3-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$d"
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

bash "$script" 1.2.3 "$work/SHA256SUMS" >"$work/voidwire.rb"
diff -u "$work/expected.rb" "$work/voidwire.rb"
echo "ok: formula matches"

if command -v ruby >/dev/null; then
  ruby -c "$work/voidwire.rb"
fi

# A SHA256SUMS without one of the targets is refused.
grep -v x86_64-apple-darwin "$work/SHA256SUMS" >"$work/SHA256SUMS.partial"
if bash "$script" 1.2.3 "$work/SHA256SUMS.partial" >/dev/null 2>"$work/err"; then
  echo "fail: a missing checksum was accepted" >&2
  exit 1
fi
grep -q "has no checksum for voidwire-1.2.3-x86_64-apple-darwin.tar.gz" "$work/err"
echo "ok: missing checksum refused"
