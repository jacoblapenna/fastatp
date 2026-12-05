#!/usr/bin/env bash
# Run the test suite against an INSTALLED wheel, never the source tree.
#
#     scripts/test-wheel.sh WHEEL PYTHON-VERSION [PYTHON-VERSION...]
#
# For each Python version: a fresh environment gets the test tools from
# uv.lock (hash-checked) and the wheel, and the suite runs from a copy of the
# repository that has no fastatp/ folder, so `import fastatp` can only find
# the wheel. One abi3 wheel is meant to serve every supported Python, so CI
# passes the oldest and the newest.
#
# tests/test_website.py is left out: it builds the site's API reference from
# the package's source, which this copy deliberately lacks. It runs in the
# ordinary jobs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ "$#" -ge 2 ] || { echo "usage: test-wheel.sh WHEEL PYTHON-VERSION..." >&2; exit 2; }
WHEEL="$(realpath "$1")"
shift

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# the tracked files as they are in this tree (a release candidate's stamped
# version included), without the package source
mkdir "$WORK/repo"
(cd "$ROOT" && git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$WORK/repo")
rm -rf "$WORK/repo/fastatp"

uv export --project "$ROOT" --frozen --extra dev --no-emit-project \
    --format requirements-txt --no-header -o "$WORK/requirements.txt" >/dev/null

for version in "$@"; do
    env="$WORK/venv-$version"
    uv venv --quiet --python "$version" "$env"
    uv pip install --quiet --python "$env/bin/python" --require-hashes -r "$WORK/requirements.txt"
    uv pip install --quiet --python "$env/bin/python" --no-deps "$WHEEL"
    echo "test-wheel: $(basename "$WHEEL") on Python $version"
    (cd "$WORK/repo" && "$env/bin/python" - <<'PY'
import pathlib, fastatp, fastatp._core
assert "site-packages" in pathlib.Path(fastatp.__file__).parts, fastatp.__file__
print("  fastatp", fastatp.__version__, "from", pathlib.Path(fastatp._core.__file__).name)
PY
    )
    (cd "$WORK/repo" && "$env/bin/python" -m pytest -q -p no:cacheprovider --ignore tests/test_website.py)
done
