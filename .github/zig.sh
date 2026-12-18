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
  0.17.1-x86_64-linux) zig_sha256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;;
  0.17.1-aarch64-linux) zig_sha256=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
  0.17.1-x86_64-macos) zig_sha256=9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7 ;;
  0.17.1-aarch64-macos) zig_sha256=75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d ;;
  *) echo "no pinned SHA-256 for Zig $ZIG_VERSION on $zig_arch-$zig_os" >&2; exit 1 ;;
esac
# The hashes are compared here, not by `sha256sum -c`: macOS's accepts
# (exit 0) a line it finds malformed, such as a short hash. The digits
# are listed, not a range: macOS's bash 3.2 lets [a-f] match uppercase.
case $zig_sha256 in
  *[!0123456789abcdef]*) zig_sha256= ;;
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
