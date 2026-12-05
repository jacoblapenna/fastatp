#!/usr/bin/env bash
# Build one fastatp wheel for a Rust target into dist/.
#
#     scripts/build-wheel.sh [TARGET] [OUT-DIR]
#
# TARGET is a Rust target triple; with none, the machine's own. CI and the
# release run this once per platform (ADR 0005 lists them), so a pull request
# builds a wheel exactly the way a release does. It needs:
#
# - the dev environment from uv.lock (`uv sync --locked --extra dev`), which
#   pins maturin and, for the Linux targets, zig;
# - the browser bundle already built (scripts/build-wasm.sh): it ships
#   inside every wheel, and a wheel without it is refused here;
# - the Rust target installed (`rustup target add TARGET`).
#
# The wheel uses Python's stable ABI (abi3), so one wheel per platform serves
# every supported Python. Linux wheels are linked against an old glibc
# (manylinux_2_28; 2_31 on armv7) or musl 1.2 by cross-compiling with zig.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-}"
OUT="${2:-$ROOT/dist}"

# a relative OUT-DIR means relative to where the caller is, not to the repo
mkdir -p -- "$OUT"
OUT="$(cd -- "$OUT" && pwd)"

# the bundle must be whole and built for this version: a stale one would ship
# a browser peer that says it is a different release from its package
STATIC="$ROOT/fastatp/browser/static"
for part in fastatp_wasm_bg.wasm fastatp_wasm.js VERSION; do
    if [ ! -s "$STATIC/$part" ]; then
        echo "build-wheel: the browser bundle is not built ($part is missing); run scripts/build-wasm.sh first" >&2
        exit 1
    fi
done
PACKAGE_VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/pyproject.toml" | head -n 1)"
BUNDLE_VERSION="$(tr -d '[:space:]' < "$STATIC/VERSION")"
if [ "$BUNDLE_VERSION" != "$PACKAGE_VERSION" ]; then
    echo "build-wheel: the browser bundle was built for $BUNDLE_VERSION, the package is $PACKAGE_VERSION; run scripts/build-wasm.sh again" >&2
    exit 1
fi

args=(build --release --locked --out "$OUT")
case "$TARGET" in
    "") ;;
    armv7-unknown-linux-gnueabihf)
        args+=(--target "$TARGET" --zig --compatibility manylinux_2_31) ;;
    *-linux-gnu)
        args+=(--target "$TARGET" --zig --compatibility manylinux_2_28) ;;
    *-linux-musl)
        args+=(--target "$TARGET" --zig --compatibility musllinux_1_2) ;;
    *)
        args+=(--target "$TARGET") ;;
esac

cd "$ROOT"
uv run --no-sync maturin "${args[@]}"
