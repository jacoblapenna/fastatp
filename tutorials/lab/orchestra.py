"""One member of the orchestra: this machine's peer.py, plus an eye on the conductor.
python orchestra.py <domain>

Runs everything peer.py runs, unchanged: it imports it. Beside it, it follows
the conductor's repo. When a Play there names this machine, this machine
decides, with its own model and its own rules, whether to play its part. If it
does, it writes a Tone into its own repo. Nothing is sent to it and nothing is
sent back: the conductor wrote a record, this machine read it and wrote one of
its own. It can start long after the Play was written and still play its part.
"""

import asyncio
import os
import socket
from datetime import UTC, datetime
from fractions import Fraction
from urllib.parse import quote

import peer  # this machine's peer, exactly as guide one left it
import uvicorn
from music import Play, Tempo, Tone, hertz

from fastatp import PeerApp
from fastatp.server.pq_tunnel import pq_tunnel_http

CONDUCTOR = os.environ.get("CONDUCTOR") or "did:web:conductor.stage"
CONDUCTOR_HOST = os.environ.get("CONDUCTOR_HOST", "conductor.stage")

# This member's own table: what each note means, in octave 4, in millihertz
# (exponent -3). The conductor never says a frequency; tuning is the member's
# business. Another member could hold another table for the same records.
NOTES = {
    "do": 261_626,
    "re": 293_665,
    "mi": 329_628,
    "fa": 349_228,
    "sol": 391_995,
    "la": 440_000,
    "ti": 493_883,
}
EXPONENT = -3

# This member's own rule, not the conductor's and not the lexicon's: it only
# plays what a person can hear. Fractions keep the comparison exact.
HEARING = (Fraction(20), Fraction(20_000))
# Above octave 10 every note in the table is past hearing, so this member
# stops there, before working out a pitch that could have any number of digits.
HIGHEST_OCTAVE = 10


def now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def pitch_of(note: str, octave: int) -> int | None:
    """This member's pitch for a note, in millihertz, or None for a note it doesn't know.

    Each octave doubles or halves the pitch. Halving an odd number of
    millihertz leaves half a millihertz over: this member rounds it to the
    nearest whole one, and its Tone says exactly which number it played."""
    if note not in NOTES:
        return None
    return round(NOTES[note] * Fraction(2) ** (octave - 4))


def my_parts(path: str, play: Play, me: str, tick_ms: int) -> list[tuple[str, Tone]]:
    """What this member writes for one Play in the conductor's repo: (rkey, Tone) pairs.

    A part this member's model refuses is skipped, not obeyed: reading a
    record is not a promise to do what it says. (A record that is not a Play
    at all never gets here: the library checks every record against its
    lexicon before a handler sees it.)
    """
    rkey = path.split("/")[1]
    tones = []
    for i, part in enumerate(play.parts):
        if part.member != me:
            continue  # someone else's part
        if part.octave > HIGHEST_OCTAVE:
            print(f"[orchestra] {path} part {i}: not a note a person can hear; not playing it")
            continue
        pitch = pitch_of(part.note, part.octave)
        if pitch is None:
            print(f"[orchestra] {path} part {i}: no note called {part.note!r} here; not playing it")
            continue
        if not HEARING[0] <= hertz(pitch, EXPONENT) <= HEARING[1]:
            print(f"[orchestra] {path} part {i}: not a note a person can hear; not playing it")
            continue
        tone = Tone(
            text=part.note,
            created_at=now(),
            play=f"at://{CONDUCTOR}/{path}",
            pitch=pitch,
            pitch_exponent=EXPONENT,
            duration_ms=part.ticks * tick_ms,
        )
        # The Tone's rkey is the Play's rkey and the part's place in it, so
        # the same part always lands at the same path. That is what makes
        # playing it idempotent: see on_play.
        tones.append((f"{rkey}-{i}", tone))
    return tones


tempo: dict[str, int | None] = {"tick_ms": None}  # the Tempo in force, once one is seen
held: list[tuple[str, Play]] = []  # Plays seen before any Tempo: they wait for one

# PeerApp is the library's follower: it checkpoints a repo, verifies it,
# tails its firehose, resumes from where it was when the connection drops,
# and hands each record it verified to the handler registered for its type.
# ordered=True hands them over one at a time, in the order they were written.
# (A handler that falls far behind has records shed rather than stall the
# follow; a member writes a few Tones a second, so none is shed here.)
#
# dedupe=False: by default the library hands over a record once per content
# (its CID). A Play has no timestamp, so the same notes for the same members
# twice are the same content at two paths, and both must be played. This
# member keys what it did on the path instead: see play_parts.
#
# The app is made in main(), once peer.py has booted its server; the two
# handlers below are registered on it there.


async def on_tempo(record: Tempo, envelope) -> None:
    # Not addressed to anyone: every member reads it, and it sets the speed
    # of everything played from here on. A new one replaces the old.
    tempo["tick_ms"] = record.tick_ms
    print(f"[{peer.domain}] tempo: a tick is {tempo['tick_ms']} ms")
    waiting, held[:] = held[:], []
    for path, play in waiting:
        await play_parts(path, play)


async def on_play(record: Play, envelope) -> None:
    path = f"{envelope.collection}/{envelope.rkey}"
    if tempo["tick_ms"] is None:
        # A checkpoint lists records by collection, so a late member can meet
        # Plays before the Tempo. Without a tempo a tick has no length: wait.
        held.append((path, record))
        return
    await play_parts(path, record)


async def play_parts(path: str, play: Play) -> None:
    assert tempo["tick_ms"] is not None
    for rkey, tone in my_parts(path, play, peer.identity.did, tempo["tick_ms"]):
        # A member that restarts reads the conductor's repo from the top,
        # Plays and all. A Tone already at this path means this part was
        # played: once is enough.
        if peer.server.repo.get_record(Tone.nsid, rkey) is not None:
            continue
        await peer.server.put_record(Tone.nsid, rkey, tone)
        print(f"[{peer.domain}] played {tone.text} for {tone.duration_ms} ms, for {tone.play}")


async def follow_the_conductor(app: PeerApp) -> None:
    # The lab is plain http, so the follow names the conductor's firehose
    # itself: the library takes plain http only from an address its operator
    # wrote. Until there is a conductor to answer, keep trying.
    firehose = f"ws://{CONDUCTOR_HOST}/xrpc/com.atproto.sync.subscribeRepos"
    firehose += f"?did={quote(CONDUCTOR, safe='')}"
    while True:
        try:
            # start_cursor=0 replays the conductor's stream from its first
            # commit, so a member that starts late hears every Play in the
            # order it was written, while the conductor still holds its stream
            # from there (the lab's does). With no cursor, or one the conductor
            # no longer has, the follow fetches the repo whole, which says
            # what it holds, not in what order
            await app.follow(CONDUCTOR, firehose_url=firehose, start_cursor=0)
        except Exception as e:
            print(f"[{peer.domain}] no conductor yet ({e!r}); trying again")
            await asyncio.sleep(1)
            continue
        # following: the library keeps the follow through a dropped
        # connection. If the follow ends anyway, follow the conductor again.
        rev = None
        while (rev := await app.follow_changed(CONDUCTOR, rev)) is not None:
            pass
        await asyncio.sleep(1)


async def main() -> None:
    web = await peer.boot()
    app = PeerApp(peer.server, dedupe=False)
    app.on(Tempo, ordered=True)(on_tempo)
    app.on(Play, ordered=True)(on_play)
    sockets = [peer.listen(socket.AF_INET, "0.0.0.0"), peer.listen(socket.AF_INET6, "::")]
    print(
        f"[{peer.domain}] serving on http://{peer.domain} (LAN)"
        f" and http://[{peer.tunnel_ip}] (tunnel)"
    )
    eye = asyncio.create_task(follow_the_conductor(app))
    print(f"[{peer.domain}] following {CONDUCTOR} for Plays")
    config = uvicorn.Config(
        web, port=80, http=pq_tunnel_http(), log_level="warning"
    )  # as peer.py's
    await uvicorn.Server(config).serve(sockets=sockets)
    eye.cancel()
    await app.aclose()


if __name__ == "__main__":
    asyncio.run(main())
