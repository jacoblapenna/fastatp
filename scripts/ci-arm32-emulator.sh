#!/usr/bin/env bash
# Make sure a 32-bit ARM container can start on this 64-bit ARM CI runner.
#
#     scripts/ci-arm32-emulator.sh IMAGE
#
# Some of GitHub's ARM hosts execute 32-bit ARM code themselves and some do
# not ("exec format error"). Where one does, this does nothing. Where one
# does not, it installs Ubuntu's own qemu-user-static and registers its
# 32-bit ARM emulator with the kernel, then checks again.
#
# The registration is by hand because the package leaves it out on a 64-bit
# ARM machine, on the assumption that such a machine runs 32-bit code
# natively. The line is the one the package registers everywhere else: the
# header of a little-endian 32-bit ARM ELF executable, handed to
# qemu-arm-static, which the kernel opens once and keeps (the F flag), so it
# is found from inside a container that does not have it.
set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: ci-arm32-emulator.sh IMAGE" >&2; exit 2; }
IMAGE="$1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

starts() { docker run --rm --platform linux/arm/v7 "$IMAGE" true; }

# Only "exec format error" means the host cannot run the code. Anything else
# Docker says (no such image, no registry, no daemon) is that problem, and
# an emulator would not help it.
if output="$(starts 2>&1)"; then
    echo "ci-arm32-emulator: this host runs 32-bit ARM itself"
    exit 0
fi
echo "$output"
if ! grep -q "exec format error" <<<"$output"; then
    echo "ci-arm32-emulator: the 32-bit ARM container failed for another reason (above)" >&2
    exit 1
fi
echo "ci-arm32-emulator: this host does not run 32-bit ARM; registering an emulator"

"$ROOT/scripts/ci-apt-install.sh" qemu-user-static
EMULATOR=/usr/bin/qemu-arm-static
[ -x "$EMULATOR" ] || { echo "ci-arm32-emulator: $EMULATOR is missing" >&2; exit 1; }

BINFMT=/proc/sys/fs/binfmt_misc
[ -e "$BINFMT/register" ] || sudo mount -t binfmt_misc binfmt_misc "$BINFMT"
if [ ! -e "$BINFMT/qemu-arm" ]; then
    magic='\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00'
    mask='\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff'
    printf '%s' ":qemu-arm:M::$magic:$mask:$EMULATOR:F" | sudo tee "$BINFMT/register" >/dev/null
fi
cat "$BINFMT/qemu-arm"

if ! starts; then
    echo "ci-arm32-emulator: a 32-bit ARM container still does not start" >&2
    exit 1
fi
echo "ci-arm32-emulator: 32-bit ARM containers run here, emulated"
