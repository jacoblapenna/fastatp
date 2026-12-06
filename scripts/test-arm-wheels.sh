#!/usr/bin/env bash
# Run the ARM Linux wheels on an ARM machine, before anything publishes them.
#
#     scripts/test-arm-wheels.sh DIST-DIR
#
# The ARM Linux wheels are cross-compiled on an x86_64 runner
# (scripts/build-wheel.sh), so building one proves nothing about whether it
# loads. This runs each where it is meant to be installed. It needs a 64-bit
# ARM Linux host with uv and docker, and DIST-DIR holding the three wheels:
#
# - aarch64 glibc (manylinux): the suite against the installed wheel, on the
#   oldest and the newest Python (scripts/test-wheel.sh, which says what it
#   leaves out);
# - aarch64 musl (musllinux): installed in an Alpine container and used
#   (scripts/smoke-wheel.py), on the oldest and the newest Python;
# - armv7 glibc (manylinux): the same in a 32-bit ARM Debian container. A
#   host that cannot execute 32-bit ARM itself needs an emulator registered
#   for it; the workflows run scripts/ci-arm32-emulator.sh first.
#
# The containers get the runtime dependencies from uv.lock, every file
# hash-checked. On musl nothing may compile. On armv7 two dependencies, cffi
# and regex, publish no wheel and are built from their (hash-checked) sdists
# with the C compiler in the image; nothing else may be. What pip fetches to
# build those two (setuptools and the like) is not in uv.lock and is not
# hash-checked: it runs in a container that is thrown away, with nothing of
# the runner mounted but the wheel, read-only, and nothing built there is
# published.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ "$#" -eq 1 ] || { echo "usage: test-arm-wheels.sh DIST-DIR" >&2; exit 2; }
DIST="$(realpath "$1")"
OLDEST=3.11
NEWEST=3.15

[ "$(uname -m)" = aarch64 ] || {
    echo "test-arm-wheels: this machine is $(uname -m), not aarch64" >&2
    exit 1
}

# the one wheel in DIST for a platform tag
wheel_for() {
    local found=("$DIST"/fastatp-*-cp311-abi3-"$1".whl)
    if [ "${#found[@]}" -ne 1 ] || [ ! -f "${found[0]}" ]; then
        echo "test-arm-wheels: expected one $1 wheel in $DIST" >&2
        exit 1
    fi
    echo "${found[0]}"
}
GLIBC="$(wheel_for manylinux_2_28_aarch64)"
MUSL="$(wheel_for musllinux_1_2_aarch64)"
ARMV7="$(wheel_for manylinux_2_31_armv7l)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
uv export --project "$ROOT" --frozen --no-dev --no-emit-project \
    --format requirements-txt --no-header -o "$WORK/runtime.txt" >/dev/null

# smoke PLATFORM BITS IMAGE WHEEL [PIP-ARGS...]: install WHEEL in a fresh
# container of IMAGE and use it, on a Python that is BITS wide. Only wheels are installed, unless PIP-ARGS
# name a dependency to build.
smoke() {
    local platform="$1" bits="$2" image="$3" wheel="$4"
    shift 4
    echo "test-arm-wheels: $(basename "$wheel") in $image ($platform)"
    docker run --rm --platform "$platform" \
        -v "$WORK/runtime.txt:/smoke/runtime.txt:ro" \
        -v "$ROOT/scripts/smoke-wheel.py:/smoke/smoke-wheel.py:ro" \
        -v "$wheel:/smoke/$(basename "$wheel"):ro" \
        -e BITS="$bits" -w /smoke "$image" sh -ec '
            python -m venv /venv
            /venv/bin/pip install --quiet --disable-pip-version-check \
                --require-hashes --only-binary :all: "$@" -r runtime.txt
            /venv/bin/pip install --quiet --disable-pip-version-check --no-deps ./*.whl
            /venv/bin/python smoke-wheel.py "$BITS"
        ' sh "$@"
}

# Not every 64-bit ARM machine executes 32-bit ARM code. Find out before
# the suite runs, not after it.
if ! docker run --rm --platform linux/arm/v7 "python:$NEWEST-bookworm" true; then
    echo "test-arm-wheels: a 32-bit ARM container did not start; Docker's error is above." \
        "If it is 'exec format error', this machine cannot execute 32-bit ARM:" \
        "it needs an emulator registered (scripts/ci-arm32-emulator.sh does it on a CI runner)" >&2
    exit 1
fi

"$ROOT/scripts/test-wheel.sh" "$GLIBC" "$OLDEST" "$NEWEST"

for version in "$OLDEST" "$NEWEST"; do
    smoke linux/arm64 64 "python:$version-alpine" "$MUSL"
    smoke linux/arm/v7 32 "python:$version-bookworm" "$ARMV7" --no-binary cffi,regex
done
echo "test-arm-wheels: all three ARM Linux wheels run"
