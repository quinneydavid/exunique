#!/usr/bin/env bash
# Installs a prebuilt Rattle compiler for CI, in third_party/rattle/rattle/build/ where the Bazel rules look.
# Rattle ships no prebuilt compiler; this is the community rattleup build of our pinned commit (3237c14),
# checked against fixed SHA-256 sums. A bootstrap of our own (CLAUDE.md) should give the same compiler.
# Refuses to touch an existing build/ (a local bootstrap). Also installs Bazelisk if `bazel` is missing.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
build="$root/third_party/rattle/rattle/build"
url=https://github.com/mikamika06/rattleup/releases/download/rattle-3237c1496/rattle-x86_64-linux.tar.zst
archive_sha=71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f
compiler_sha=f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
checked_sha=5e7eba556b6e8ea40790132df99c77328b25a58ea0beb02f2bbf1f9613d0f785
bazelisk_url=https://github.com/bazelbuild/bazelisk/releases/download/v1.27.0/bazelisk-linux-amd64
bazelisk_sha=e1508323f347ad1465a887bc5d2bfb91cffc232d11e8e997b623227c6b32fb76
cache=${RATTLE_DL_CACHE:-$HOME/.cache/rattle-dl}

if [ -e "$build" ]; then echo "fetch-rattle: $build exists, leaving it alone" >&2; exit 1; fi
# Rattle's source at the pinned commit: the submodule in a git checkout, else (a copy without the gitlink,
# such as a public release) a shallow clone of that exact commit.
pin=3237c1496bb7566637d2bacf51c67d8c984d4e56
src="$root/third_party/rattle"
if [ ! -f "$src/rattle/MODULE.bazel" ]; then
  if git -C "$root" ls-files --stage third_party/rattle 2>/dev/null | grep -q '^160000'; then
    git -C "$root" submodule update --init third_party/rattle
  else
    mkdir -p "$src"
    git -C "$src" init -q
    git -C "$src" fetch -q --depth 1 https://github.com/anthropics/rattle.git "$pin"
    git -C "$src" checkout -q FETCH_HEAD
  fi
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$pin" ] || { echo "fetch-rattle: third_party/rattle is not at $pin" >&2; exit 1; }
mkdir -p "$cache"
a="$cache/rattle-x86_64-linux.tar.zst"
if ! echo "$archive_sha  $a" | sha256sum -c --status 2>/dev/null; then
  curl -fsSL --retry 3 -o "$a.part" "$url" && mv "$a.part" "$a"
fi
echo "$archive_sha  $a" | sha256sum -c --quiet
x=$(mktemp -d "$cache/x.XXXXXX")
tar --zstd -xf "$a" -C "$x"
d="$x/rattle-x86_64-linux"
echo "$compiler_sha  $d/bin/rattle" | sha256sum -c --quiet
echo "$checked_sha  $d/checked.tar.gz" | sha256sum -c --quiet
mkdir -p "$build"
install -m 0755 "$d/bin/rattle" "$build/rattle"
tar -xzf "$d/checked.tar.gz" -C "$build"   # holds checked/
rm -rf "$x"
# Steps already checked when the compiler was built are taken from build/checked (rattle/bazel/checked.bzl).
grep -qxF 'build --define checked=take' "$root/user.bazelrc" 2>/dev/null || echo 'build --define checked=take' >> "$root/user.bazelrc"

if ! command -v bazel >/dev/null; then
  mkdir -p "$HOME/.local/bin"
  curl -fsSL --retry 3 -o "$HOME/.local/bin/bazel" "$bazelisk_url"
  echo "$bazelisk_sha  $HOME/.local/bin/bazel" | sha256sum -c --quiet
  chmod +x "$HOME/.local/bin/bazel"
  echo "fetch-rattle: installed Bazelisk in ~/.local/bin" >&2
fi
echo "fetch-rattle: rattle $(cut -c1-12 <<<"$compiler_sha") in $build"
