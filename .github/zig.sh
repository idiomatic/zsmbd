# Sourced in CI (Linux containers and macOS runners): installs Zig
# $ZIG_VERSION under $ZIG_PREFIX (default /opt), refusing a tarball whose
# SHA-256 isn't the pinned one, and puts it on PATH, for later steps too
# when run in a GitHub Actions step. The sums are those ziglang.org
# publishes in download/index.json, whose minisign signatures (key
# RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U) were checked
# when they were pinned. A new ZIG_VERSION needs new sums here.
zig_arch=$(uname -m)
case $zig_arch in arm64) zig_arch=aarch64 ;; esac
case $(uname -s) in
  Darwin) zig_os=macos ;;
  *) zig_os=linux ;;
esac
case "$ZIG_VERSION-$zig_arch-$zig_os" in
  0.17.0-x86_64-linux) zig_sha256=1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026 ;;
  0.17.0-aarch64-linux) zig_sha256=9e8d11661d4ae3bd57702a3832781e23ad151dde5798e16a5ccd503f65234ff8 ;;
  0.17.0-x86_64-macos) zig_sha256=4f9a1c5269aa17ebda5e6d3c2b89d6cbf36f7d2b22a0306e9ab98f25f95529c6 ;;
  0.17.0-aarch64-macos) zig_sha256=b607e9b9234790a008116ae5bdb71c6243b84b9fb42a53a9e70fde41c06c536a ;;
  *) echo "no pinned SHA-256 for Zig $ZIG_VERSION on $zig_arch-$zig_os" >&2; exit 1 ;;
esac
# The hashes are compared here, not by `sha256sum -c`: macOS's accepts
# (exit 0) a line it finds malformed, such as a short hash.
case $zig_sha256 in
  *[!0-9a-f]*) zig_sha256= ;;
esac
if [ ${#zig_sha256} -ne 64 ]; then
  echo "the pinned SHA-256 for Zig $ZIG_VERSION on $zig_arch-$zig_os isn't 64 lowercase hex digits" >&2
  exit 1
fi
zig_name="zig-$zig_arch-$zig_os-$ZIG_VERSION"
zig_prefix=${ZIG_PREFIX:-/opt}
curl -fsSLo "/tmp/$zig_name.tar.xz" "https://ziglang.org/download/$ZIG_VERSION/$zig_name.tar.xz"
if command -v sha256sum >/dev/null; then
  zig_got=$(sha256sum "/tmp/$zig_name.tar.xz")
else
  zig_got=$(shasum -a 256 "/tmp/$zig_name.tar.xz")
fi
zig_got=${zig_got%% *}
if [ "$zig_got" != "$zig_sha256" ]; then
  echo "Zig tarball SHA-256 $zig_got isn't the pinned $zig_sha256" >&2
  exit 1
fi
echo "Zig tarball SHA-256 matches the pin"
mkdir -p "$zig_prefix"
tar -xJf "/tmp/$zig_name.tar.xz" -C "$zig_prefix"
export PATH="$zig_prefix/$zig_name:$PATH"
if [ -n "${GITHUB_PATH:-}" ]; then echo "$zig_prefix/$zig_name" >>"$GITHUB_PATH"; fi
