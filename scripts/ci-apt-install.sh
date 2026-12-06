#!/usr/bin/env bash
# Install packages from Ubuntu's archive on a CI runner, riding out a mirror
# that hiccups.
#
#     scripts/ci-apt-install.sh PACKAGE [PACKAGE...]
#
# The index fetch has failed on a mirror DNS hiccup before, and a job a merge
# depends on should not fail for that. A failed attempt is retried with
# growing waits (10, 20, 40, 80 s); one that persists still fails, with the
# last output and the mirror's name.
set -uo pipefail

[ "$#" -ge 1 ] || { echo "usage: ci-apt-install.sh PACKAGE..." >&2; exit 2; }

delay=10
attempts=5
log="$(mktemp)"
for attempt in $(seq 1 "$attempts"); do
    echo "::group::apt attempt $attempt of $attempts"
    if sudo apt-get -o Acquire::Retries=3 update 2>&1 | tee "$log" \
        && sudo apt-get -o Acquire::Retries=3 install -y --no-install-recommends "$@" 2>&1 \
            | tee -a "$log"; then
        echo "::endgroup::"
        exit 0
    fi
    echo "::endgroup::"
    if [ "$attempt" -lt "$attempts" ]; then
        echo "apt attempt $attempt failed; retrying in ${delay}s"
        sleep "$delay"
        delay=$((delay * 2))
    fi
done
mirrors=$(grep -hs '^URIs:' /etc/apt/sources.list.d/ubuntu.sources | sed 's/^URIs: *//' | sort -u | paste -sd ' ')
echo "last apt output:"
tail -n 20 "$log"
echo "::error title=apt install failed::apt-get failed $attempts times for $* against ${mirrors:-the configured mirror}; not a flake, or the mirror is down"
exit 1
