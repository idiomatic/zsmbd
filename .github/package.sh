#!/bin/sh
# Builds test/package, a host that depends on libsmbd as a Zig package,
# against this checkout fetched the way an embedder's `zig fetch` gets it:
# only what build.zig.zon's `.paths` lists, so a file libsmbd needs that
# the package leaves out fails here. Run from the checkout's root. It
# packs Git's files (with uncommitted changes to them), so an untracked
# file can't stand in for one the repository lacks.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tree=$(git stash create)
git archive --format=tar.gz -o "$tmp/zsmbd.tar.gz" "${tree:-HEAD}"
cp -R test/package "$tmp/host"
cd "$tmp/host"
zig fetch --save=smbd_agentic "$tmp/zsmbd.tar.gz"
zig build
echo "package: a host built against the fetched package"
