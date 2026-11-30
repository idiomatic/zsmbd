# Sourced in CI's Linux containers: installs Zig $ZIG_VERSION in /opt,
# refusing a tarball whose SHA-256 isn't the pinned one, and puts it on
# PATH. The sums are those ziglang.org publishes in download/index.json,
# whose minisign signatures (key
# RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U) were checked
# when they were pinned. A new ZIG_VERSION needs new sums here.
case "$ZIG_VERSION-$(uname -m)" in
  0.17.0-x86_64) zig_sha256=1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026 ;;
  0.17.0-aarch64) zig_sha256=9e8d11661d4ae3bd57702a3832781e23ad151dde5798e16a5ccd503f65234ff8 ;;
  *) echo "no pinned SHA-256 for Zig $ZIG_VERSION on $(uname -m)" >&2; exit 1 ;;
esac
zig_name="zig-$(uname -m)-linux-$ZIG_VERSION"
curl -fsSLo "/tmp/$zig_name.tar.xz" "https://ziglang.org/download/$ZIG_VERSION/$zig_name.tar.xz"
echo "$zig_sha256  /tmp/$zig_name.tar.xz" | sha256sum -c -
tar -xJf "/tmp/$zig_name.tar.xz" -C /opt
export PATH="/opt/$zig_name:$PATH"
