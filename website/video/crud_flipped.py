"""Draw the local CUD essay's video: traditional CRUD beside symmetric peers.

    python website/video/crud_flipped.py           writes crud-flipped.svg beside this file
    python website/video/crud_flipped.py --check   exits 1 if that file is out of date

The picture is one SVG that animates itself with CSS, so it plays wherever an
image does (the README on GitHub included) and is the single source the video
is made from: `render.py` steps it frame by frame and encodes the MP4. To
change the video, change this file, write the SVG, then render.

Every moving part runs on one timeline, `LENGTH` seconds long. A part's
keyframes are written in seconds here and turned into percentages of it.
Standard library only.
"""

import itertools
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "crud-flipped.svg"
LENGTH = 90.0  # seconds

# The site's dark theme (tutorials/conductor/src/brand/tokens.css). A video
# cannot follow the reader's theme, so the frame is always the dark one.
FRAME = "#0a0c0e"
BG = "#101214"
SURFACE = "#171a1d"
RAISED = "#20242a"
BORDER = "#333a42"
TEXT = "#eceef0"
SOFT = "#c9ced4"
MUTED = "#939ba5"
ORANGE = "#ff9a3d"  # the brand: a peer's ring and its read port
GREEN = "#8fd16a"  # a signature checked out
TEAL = "#5fd4c4"  # inside the private tunnel
YELLOW = "#f2d349"  # a key, and the mark a key makes

SANS = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
MONO = "ui-monospace, 'JetBrains Mono', Menlo, Consolas, monospace"

Stop = tuple[float, dict[str, float]]


class Timeline:
    """Hands out one CSS animation per moving part."""

    def __init__(self) -> None:
        self.rules: list[str] = []

    def part(self, body: str, stops: list[Stop], steady: bool = False) -> str:
        """`body` in a group that follows `stops`: (second, {o, x, y}), where a
        key left out keeps its last value. Before the first stop the part is
        as the first stop says, and after the last as the last. A `steady`
        part moves at one speed; any other eases from stop to stop."""
        name = f"p{len(self.rules)}"
        state = {"o": 1.0, "x": 0.0, "y": 0.0}
        frames: list[tuple[float, dict[str, float]]] = []
        for second, change in stops:
            state = {**state, **change}
            frames.append((second, state))
        frames = [(0.0, frames[0][1]), *frames, (LENGTH, frames[-1][1])]
        steps = "".join(
            f"{100 * second / LENGTH:.3f}%{{opacity:{s['o']:g};"
            f"transform:translate({s['x']:g}px,{s['y']:g}px)}}"
            for second, s in frames
        )
        pace = ";animation-timing-function:linear" if steady else ""
        self.rules.append(f"@keyframes {name}{{{steps}}}.{name}{{animation-name:{name}{pace}}}")
        return f'<g class="{name}">{body}</g>'

    def show(self, body: str, start: float, end: float | None = None, fade: float = 0.5) -> str:
        """`body`, fading in at `start` and, if `end` is given, out by it."""
        stops: list[Stop] = [(start, {"o": 0}), (start + fade, {"o": 1})]
        if end is not None:
            stops += [(end - fade, {"o": 1}), (end, {"o": 0})]
        return self.part(body, stops)

    def travel(self, body: str, trips: list[list[tuple[float, float, float]]]) -> str:
        """`body` (drawn around 0,0) carried along each trip's (second, x, y)
        points, fading in as a trip starts and out as it ends."""
        fade = 0.3
        stops: list[Stop] = []
        for trip in trips:
            start, end = trip[0][0], trip[-1][0]

            def where(second: float, trip: list[tuple[float, float, float]] = trip) -> Stop:
                for (t0, x0, y0), (t1, x1, y1) in itertools.pairwise(trip):
                    if t0 <= second <= t1:
                        along = (second - t0) / (t1 - t0)
                        return second, {"x": x0 + along * (x1 - x0), "y": y0 + along * (y1 - y0)}
                raise ValueError(f"{second} is outside the trip")

            for second in sorted({t for t, _, _ in trip} | {start + fade, end - fade}):
                at, state = where(second)
                stops.append((at, {**state, "o": 0 if second in (start, end) else 1}))
        return self.part(body, stops, steady=True)


def text(
    x: float,
    y: float,
    words: str,
    size: int = 14,
    fill: str = MUTED,
    font: str = SANS,
    weight: int = 400,
) -> str:
    return (
        f'<text x="{x:g}" y="{y:g}" text-anchor="middle" font-size="{size}" '
        f'font-weight="{weight}" font-family="{font}" fill="{fill}">{escape(words)}</text>'
    )


def key(x: float, y: float, scale: float = 1.0, color: str = YELLOW) -> str:
    return (
        f'<g transform="translate({x - 11 * scale:g},{y:g}) scale({scale:g})" fill="none" '
        f'stroke="{color}" stroke-width="2.5" stroke-linecap="round">'
        '<circle cx="0" cy="0" r="6"/><path d="M6 0 H22 M16 0 V6 M21 0 V5"/></g>'
    )


def page(x: float, y: float, dashed: bool = False, stroke: str = SOFT) -> str:
    dash = ' stroke-dasharray="3 3"' if dashed else ""
    return (
        f'<rect x="{x - 9:g}" y="{y - 11:g}" width="18" height="22" rx="3" fill="{RAISED}" '
        f'stroke="{stroke}" stroke-width="1.5"{dash}/>'
        f'<path d="M{x - 5:g} {y - 5:g} H{x + 5:g} M{x - 5:g} {y - 1:g} H{x + 2:g}" '
        f'stroke="{MUTED}" stroke-width="1.5" stroke-linecap="round"/>'
    )


def record(
    x: float, y: float, checked: bool = False, dashed: bool = False, stroke: str = SOFT
) -> str:
    """A page with the key's yellow mark on it (signed), or a green tick
    (a copy whose signature the reader has checked)."""
    badge = f'<circle cx="{x + 7:g}" cy="{y + 9:g}" r="6.5" fill="{GREEN if checked else YELLOW}"/>'
    if checked:
        mark = f"M{x + 4:g} {y + 9:g} l2.2 2.2 l4 -4.4"
    else:
        mark = f"M{x + 3.6:g} {y + 10:g} q1.6 -4 3 -0.6 q1.2 2.6 3.6 -1.4"
    return (
        page(x, y, dashed, stroke)
        + badge
        + f'<path d="{mark}" fill="none" stroke="{BG}" stroke-width="1.6" '
        'stroke-linecap="round" stroke-linejoin="round"/>'
    )


def stack(x: float, y: float, checked: bool = False) -> str:
    return (
        page(x + 6, y - 6, checked, MUTED)
        + page(x + 3, y - 3, checked, MUTED)
        + record(x, y, checked, dashed=checked)
    )


def arrow(x1: float, y1: float, x2: float, y2: float, color: str = MUTED, w: float = 2) -> str:
    dx, dy = x2 - x1, y2 - y1
    length = (dx * dx + dy * dy) ** 0.5
    ux, uy = dx / length, dy / length
    hx, hy = x2 - 7 * ux, y2 - 7 * uy
    return (
        f'<path d="M{x1:g} {y1:g} L{hx:.1f} {hy:.1f}" stroke="{color}" stroke-width="{w:g}" '
        'stroke-linecap="round" fill="none"/>'
        f'<path d="M{x2:g} {y2:g} L{hx - 4 * uy:.1f} {hy + 4 * ux:.1f} '
        f'L{hx + 4 * uy:.1f} {hy - 4 * ux:.1f} Z" fill="{color}"/>'
    )


def pill(width: float, label: str) -> str:
    """A secret in flight, drawn around 0,0: a key and what it is called."""
    return (
        f'<rect x="{-width / 2:g}" y="-16" width="{width:g}" height="32" rx="16" '
        f'fill="{RAISED}" stroke="{YELLOW}" stroke-width="1.5"/>'
        + key(-width / 2 + 24, 0, 0.7)
        + f'<text x="{-width / 2 + 38:g}" y="5" font-size="14" font-family="{MONO}" '
        f'fill="{YELLOW}">{label}</text>'
    )


def chip(x: float, width: float, label: str) -> str:
    """Something the server keeps that is not a secret: a hash, a token's id."""
    return (
        f'<rect x="{x - width / 2:g}" y="364" width="{width:g}" height="28" rx="14" '
        f'fill="{RAISED}" stroke="{MUTED}" stroke-width="1.5" stroke-dasharray="3 3"/>'
        + text(x, 383, label, 13, MUTED, MONO)
    )


def caption(tl: Timeline, x: float, words: str, start: float, end: float | None) -> str:
    def wrap(width: int) -> list[str]:
        lines: list[str] = []
        for word in words.split():
            if lines and len(lines[-1]) + 1 + len(word) <= width:
                lines[-1] += " " + word
            else:
                lines.append(word)
        return lines

    # as few lines as fit, then as even as they go: no last line of one word
    lines = wrap(52)
    for width in range(52, 0, -1):
        if len(wrap(width)) > len(lines):
            break
        lines = wrap(width)
    body = "".join(text(x, 610 + 30 * i, line, 21, SOFT) for i, line in enumerate(lines))
    return tl.show(body, start, end, fade=0.4)


def left(tl: Timeline) -> str:
    """Traditional CRUD: a secret crosses to log in, then a token crosses
    with every request."""
    out = [
        f'<path d="M206 320 H400" stroke="{BORDER}" stroke-width="2"/>',
        tl.travel(
            pill(104, "secret"),
            [[(4.6, 262, 320), (5.2, 262, 320), (8.0, 346, 320), (8.6, 392, 320)]],
        ),
        tl.travel(
            pill(100, "token"),
            [[(9.8, 346, 320), (10.4, 346, 320), (12.2, 258, 320), (12.8, 214, 320)]],
        ),
    ]
    # C, R, U and D, one a second, for the rest of the video
    for i, letter in enumerate("CRUD"):
        body = (
            f'<rect x="-21" y="-16" width="42" height="32" rx="16" fill="{RAISED}" '
            f'stroke="{YELLOW}" stroke-width="1.5"/>'
            f'<text x="-13" y="5" font-size="14" font-weight="700" font-family="{MONO}" '
            f'fill="{TEXT}">{letter}</text>' + key(8, 0, 0.55)
        )
        trips: list[list[tuple[float, float, float]]] = []
        start = 13.2 + i
        while start + 3.6 < LENGTH:
            trips.append([(start, 216, 320), (start + 3.6, 390, 320)])
            start += 4
        out.append(tl.travel(body, trips))
    out += [
        f'<circle cx="130" cy="320" r="76" fill="{SURFACE}" stroke="{MUTED}" stroke-width="2"/>',
        text(130, 312, "user", 17, TEXT),
        key(130, 342),
        tl.show(key(130, 366, 0.6), 12.5),
        f'<circle cx="500" cy="320" r="100" fill="{SURFACE}" stroke="{MUTED}" stroke-width="2"/>',
        text(500, 278, "server", 15),
        text(500, 322, "CRUD", 28, TEXT, MONO, 700),
        text(500, 346, "all the data", 13),
        tl.show(chip(469, 66, "# hash"), 8.6),
        tl.show(chip(535, 50, "jti"), 9.6),
        tl.show(text(303, 290, "every request", 13, YELLOW), 13.6),
        text(320, 66, "Traditional CRUD", 26, TEXT, SANS, 600),
    ]
    return "".join(out)


def peer(tl: Timeline, cx: float, side: int, name: str) -> tuple[str, str]:
    """One peer, as (what sits under the records in flight, what sits over
    them). `side` is 1 when its read port faces right, -1 when it faces left."""
    cud_x, port_x, stack_x = cx - 42 * side, cx + 120 * side, cx + 46 * side
    under = [
        f'<circle cx="{cx:g}" cy="320" r="120" fill="{SURFACE}" stroke="{ORANGE}" '
        'stroke-width="2"/>',
        # before the split: one word
        tl.show(
            text(cx, 290, "peer", 15)
            + text(cx, 332, "CRUD", 28, TEXT, MONO, 700)
            + text(cx, 356, "its own data", 13),
            0,
            21.6,
        ),
        tl.show(text(cx, 232, "peer", 14), 22.4),
        # create, update and delete sink inside
        tl.part(
            f'<circle cx="0" cy="0" r="40" fill="{BG}" stroke="{SOFT}" stroke-width="2"/>'
            + text(0, 7, "CUD", 19, TEXT, MONO, 700),
            [
                (21.6, {"o": 0, "x": cx - 16 * side, "y": 322}),
                (22.4, {"o": 1}),
                (24.4, {"x": cud_x, "y": 292}),
            ],
        ),
        # the key, and a change being signed by it
        tl.show(
            f'<circle cx="{cud_x:g}" cy="378" r="22" fill="{BG}" stroke="{YELLOW}" '
            'stroke-width="2"/>' + key(cud_x, 378, 0.8) + text(cud_x, 418, "key", 13),
            27.3,
        ),
        tl.show(
            arrow(cud_x, 334, cud_x, 354) + arrow(cud_x + 16 * side, 362, stack_x - 17 * side, 297),
            28,
        ),
        tl.show(
            arrow(cud_x, 334, cud_x, 354, GREEN)
            + arrow(cud_x + 16 * side, 362, stack_x - 17 * side, 297, GREEN)
            + text(cx - 84 * side, 350, "sign", 13, GREEN),
            28,
            33.6,
        ),
        tl.travel(
            page(0, 0),
            [[(28.6, cud_x, 292), (29.1, cud_x, 300), (30.1, cud_x, 378), (30.5, cud_x, 378)]],
        ),
        tl.travel(
            record(0, 0),
            [[(30.2, cud_x, 378), (30.7, cud_x, 378), (31.9, stack_x, 292), (32.4, stack_x, 292)]],
        ),
        tl.show(stack(stack_x, 292) + text(stack_x + 2, 326, "records", 12), 31.9),
        tl.show(
            stack(stack_x, 366, checked=True) + text(stack_x + 2, 400, "checked copy", 12),
            38.7 if side == -1 else 39.6,
        ),
    ]
    over = [
        # read faces out
        tl.part(
            f'<rect x="-18" y="-24" width="36" height="48" rx="8" fill="{RAISED}" '
            f'stroke="{ORANGE}" stroke-width="2"/>' + text(0, 8, "R", 21, TEXT, MONO, 700),
            [
                (21.6, {"o": 0, "x": cx + 30 * side, "y": 322}),
                (22.4, {"o": 1}),
                (24.4, {"x": port_x, "y": 320}),
            ],
        ),
        f'<rect x="{cx - 92:g}" y="427" width="184" height="26" rx="13" fill="{RAISED}" '
        f'stroke="{ORANGE}" stroke-width="1.5"/>',
        text(cx, 445, f"did:web:{name}.example", 13, TEXT, MONO),
    ]
    return "".join(under), "".join(over)


def bubble(cx: float, cy: float, words: str, side: int) -> str:
    """What a record says, with the key's mark on it. `side` is which way
    its tail leans."""
    width = len(words) * 7.6 + 34
    x = cx - width / 2
    return (
        f'<path d="M{cx - 10 * side:g} {cy + 15:g} l{-8 * side:g} 12 l{-4 * side:g} -12 Z" '
        f'fill="{RAISED}" stroke="{SOFT}" stroke-width="1.5"/>'
        f'<rect x="{x:g}" y="{cy - 15:g}" width="{width:g}" height="30" rx="10" '
        f'fill="{RAISED}" stroke="{SOFT}" stroke-width="1.5"/>'
        f'<text x="{x + 12:g}" y="{cy + 5:g}" font-size="13" font-family="{SANS}" '
        f'fill="{TEXT}">{escape(words)}</text>'
        f'<circle cx="{x + width - 2:g}" cy="{cy + 12:g}" r="6.5" fill="{YELLOW}"/>'
        f'<path d="M{x + width - 5.4:g} {cy + 13:g} q1.6 -4 3 -0.6 q1.2 2.6 3.6 -1.4" '
        f'fill="none" stroke="{BG}" stroke-width="1.5" stroke-linecap="round"/>'
    )


def name_tag(cx: float, y: float, did: str, width: float) -> str:
    return (
        f'<rect x="{cx - width / 2:g}" y="{y:g}" width="{width:g}" height="24" rx="12" '
        f'fill="{RAISED}" stroke="{ORANGE}" stroke-width="1.5"/>'
        + text(cx, y + 16, did, 12, TEXT, MONO)
    )


def small_port(x: float) -> str:
    return (
        f'<rect x="{x - 14:g}" y="280" width="28" height="40" rx="7" fill="{RAISED}" '
        f'stroke="{ORANGE}" stroke-width="2"/>' + text(x, 306, "R", 17, TEXT, MONO, 700)
    )


def checking(path: str) -> str:
    return (
        f'<path d="{path}" stroke="{GREEN}" stroke-width="1.5" stroke-dasharray="4 4" fill="none"/>'
    )


def middle(label: str) -> str:
    """The bigger peer in the middle of three: a host, or a model."""
    return (
        f'<circle cx="960" cy="300" r="100" fill="{SURFACE}" stroke="{ORANGE}" stroke-width="2"/>'
        + text(960, 228, label, 14, TEXT)
        + f'<circle cx="934" cy="350" r="20" fill="{BG}" stroke="{SOFT}" stroke-width="2"/>'
        + text(934, 354, "CUD", 11, TEXT, MONO, 700)
        + f'<circle cx="988" cy="350" r="14" fill="{BG}" stroke="{YELLOW}" stroke-width="2"/>'
        + key(988, 350, 0.55)
    )


def small(tl: Timeline, cx: float, side: int, name: str, copy_at: float) -> tuple[str, str]:
    """A smaller peer beside the middle one, as (under the records in
    flight, over them). Its checked copy of what it reads shows at `copy_at`."""
    cud_x, stack_x = cx - 24 * side, cx + 26 * side
    under = (
        f'<circle cx="{cx:g}" cy="300" r="72" fill="{SURFACE}" stroke="{ORANGE}" '
        'stroke-width="2"/>'
        + text(cx, 254, name, 14, TEXT)
        + f'<circle cx="{cud_x:g}" cy="292" r="24" fill="{BG}" stroke="{SOFT}" stroke-width="2"/>'
        + text(cud_x, 297, "CUD", 13, TEXT, MONO, 700)
        + f'<circle cx="{cud_x:g}" cy="342" r="14" fill="{BG}" stroke="{YELLOW}" '
        'stroke-width="2"/>'
        + key(cud_x, 342, 0.55)
        + arrow(cud_x, 317, cud_x, 327, MUTED, 1.5)
        + stack(stack_x, 286)
        + tl.show(stack(stack_x, 330, checked=True), copy_at)
    )
    return under, small_port(cx + 72 * side)


LANES = (
    arrow(818, 293, 846, 293, GREEN, 1.5)
    + arrow(846, 307, 818, 307, GREEN, 1.5)
    + arrow(1102, 293, 1074, 293, GREEN, 1.5)
    + arrow(1074, 307, 1102, 307, GREEN, 1.5)
)
Trip = list[tuple[float, float, float]]


def flip(trip: Trip, later: float = 0.0) -> Trip:
    """The same trip on the other side of the picture, `later` seconds on."""
    return [(t + later, 1920 - x, y) for t, x, y in trip]


def hosted(tl: Timeline) -> str:
    """A host between alice and bob: each signs its own records, the host
    checks and serves them under names on its own domain, and every reader
    checks what it reads. Then the same picture as a conversation."""
    a_under, a_over = small(tl, 730, 1, "alice", 62.8)
    b_under, b_over = small(tl, 1190, -1, "bob", 63.6)
    to_host: Trip = [(56.6, 756, 286), (57.3, 802, 293), (58.0, 860, 293), (58.7, 914, 278),
                     (59.2, 914, 278)]  # fmt: skip
    from_host: Trip = [(60.6, 1006, 278), (61.4, 860, 307), (62.0, 802, 307), (62.6, 756, 330),
                       (63.1, 756, 330)]  # fmt: skip
    # a message from alice, through the host, to bob; and bob's reply
    said: Trip = [(65.2, 756, 286), (65.9, 802, 293), (66.5, 860, 293), (67.3, 1060, 307),
                  (67.9, 1118, 307), (68.5, 1164, 330), (68.9, 1164, 330)]  # fmt: skip
    again = [(t + 18.0, x, y) for t, x, y in said]
    body = "".join(
        [
            tl.show(
                f'<path d="M816 300 H846 M1074 300 H1104" stroke="{BORDER}" stroke-width="2"/>',
                0,
                56.8,
            ),
            tl.show(LANES, 56.4),
            a_under,
            b_under,
            middle("host"),
            stack(960, 278),
            text(962, 312, "its own", 11),
            tl.show(stack(914, 278, checked=True) + text(916, 312, "alice", 11), 59.0),
            tl.show(stack(1006, 278, checked=True) + text(1008, 312, "bob", 11), 60.2),
            tl.travel(record(0, 0), [to_host]),
            tl.travel(record(0, 0), [flip(to_host, 1.2)]),
            tl.travel(record(0, 0), [from_host]),
            tl.travel(record(0, 0), [flip(from_host, 0.8)]),
            tl.travel(record(0, 0), [said, again]),
            tl.travel(record(0, 0), [flip(said, 3.8), flip(again, 0.8)]),
            a_over,
            b_over,
            small_port(860),
            small_port(1060),
            tl.show(name_tag(960, 414, "did:web:app.example", 216), 49.6),
            tl.show(name_tag(960, 444, "did:web:alice.app.example", 216), 50.6),
            tl.show(name_tag(960, 474, "did:web:bob.app.example", 216), 51.4),
            # the host checks what it hosts, and each reader checks what it reads
            tl.show(checking("M905 292 C 820 340, 820 440, 850 456"), 58.7),
            tl.show(checking("M1015 292 C 1100 340, 1100 470, 1070 486"), 59.9),
            tl.show(
                checking("M752 344 C 740 430, 780 486, 850 486")
                + text(760, 470, "check", 13, GREEN),
                62.6,
            ),
            tl.show(
                checking("M1168 344 C 1180 420, 1140 456, 1070 456")
                + text(1160, 440, "check", 13, GREEN),
                63.4,
            ),
            tl.show(bubble(736, 188, "lunch at noon?", -1), 64.6),
            tl.show(bubble(1184, 188, "see you there", 1), 68.4),
        ]
    )
    # here for the hosted scenes, away for the workload, back for the close
    return tl.part(
        body,
        [(48.4, {"o": 0}), (49.4, {"o": 1}), (73.0, {"o": 1}), (73.8, {"o": 0}),
         (82.0, {"o": 0}), (82.8, {"o": 1})],
    )  # fmt: skip


def work(tl: Timeline) -> str:
    """A workload: a model in the middle writes one request, and a tool on
    each side answers with a record of its own. Nobody is hosted; each has
    its own name, and every reader checks what it reads."""
    a_under, a_over = small(tl, 730, 1, "tool", 76.8)
    b_under, b_over = small(tl, 1190, -1, "tool", 76.8)
    request: Trip = [(75.0, 960, 278), (75.6, 860, 307), (76.1, 802, 307), (76.6, 756, 330),
                     (77.0, 756, 330)]  # fmt: skip
    bid: Trip = [(78.4, 756, 286), (79.0, 802, 293), (79.5, 860, 293), (80.0, 914, 278),
                 (80.4, 914, 278)]  # fmt: skip
    body = "".join(
        [
            LANES,
            a_under,
            b_under,
            middle("model"),
            stack(960, 278),
            text(962, 312, "requests", 11),
            tl.show(stack(914, 278, checked=True) + text(916, 312, "bids", 11), 80.2),
            tl.show(stack(1006, 278, checked=True) + text(1008, 312, "bids", 11), 80.6),
            tl.travel(record(0, 0), [request]),
            tl.travel(record(0, 0), [flip(request)]),
            tl.travel(record(0, 0), [bid]),
            tl.travel(record(0, 0), [flip(bid, 0.4)]),
            a_over,
            b_over,
            small_port(860),
            small_port(1060),
            name_tag(960, 414, "did:web:concierge.example", 216),
            name_tag(730, 386, "did:web:hoot.example", 168),
            name_tag(1190, 386, "did:web:jitney.example", 168),
            # each tool checks the request against the model's name
            tl.show(
                checking("M768 340 C 822 346, 836 392, 850 422")
                + checking("M1152 340 C 1098 346, 1084 392, 1070 422")
                + text(790, 440, "check", 13, GREEN)
                + text(1130, 440, "check", 13, GREEN),
                76.6,
            ),
            # and the model checks each bid against that tool's name
            tl.show(checking("M908 294 C 884 346, 856 398, 820 398"), 80.0),
            tl.show(checking("M1012 294 C 1036 346, 1064 398, 1100 398"), 80.4),
            tl.show(bubble(960, 160, "request: a ride to the airport", -1), 74.4),
            tl.show(bubble(730, 196, "bid: $18, 4 min", -1), 77.4),
            tl.show(bubble(1190, 196, "bid: $22, 2 min", 1), 78.0),
        ]
    )
    return tl.part(body, [(73.4, {"o": 0}), (74.2, {"o": 1}), (81.8, {"o": 1}), (82.6, {"o": 0})])


def pair(tl: Timeline) -> str:
    """Two peers: writes stay inside and are signed there; only signed
    records cross, and each reader checks them against the writer's name."""
    a_under, a_over = peer(tl, 780, 1, "alice")
    b_under, b_over = peer(tl, 1140, -1, "bob")
    teal_record = record(0, 0, stroke=TEAL)
    flights = [
        # the first record each way, from one peer's stack to the other's copy
        tl.travel(
            record(0, 0),
            [
                [
                    (34.8, 826, 292),
                    (36.0, 900, 306),
                    (37.4, 1020, 306),
                    (38.2, 1094, 366),
                    (38.9, 1094, 366),
                ]
            ],
        ),
        tl.travel(
            record(0, 0),
            [
                [
                    (35.7, 1094, 292),
                    (36.9, 1020, 336),
                    (38.3, 900, 336),
                    (39.1, 826, 366),
                    (39.8, 826, 366),
                ]
            ],
        ),
        # then a steady trade, port to port
        tl.travel(record(0, 0), [[(39.8, 904, 306), (41.6, 1016, 306)]]),
        tl.travel(record(0, 0), [[(40.4, 1016, 336), (42.2, 904, 336)]]),
        tl.travel(teal_record, [[(t, 904, 306), (t + 1.8, 1016, 306)] for t in (43.2, 45.6)]),
        tl.travel(teal_record, [[(t, 1016, 336), (t + 1.8, 904, 336)] for t in (44.4, 46.8)]),
    ]
    lanes = arrow(922, 306, 1000, 306, GREEN, 1.5) + arrow(998, 336, 920, 336, GREEN, 1.5)
    tunnel = (
        f'<rect x="920" y="286" width="80" height="68" rx="16" fill="{TEAL}" '
        f'fill-opacity="0.13" stroke="{TEAL}" stroke-width="2"/>'
        + arrow(922, 306, 1000, 306, TEAL, 1.5)
        + arrow(998, 336, 920, 336, TEAL, 1.5)
        + text(968, 262, "private tunnel", 13, TEAL)
        + f'<rect x="907" y="253" width="9" height="7" rx="1.5" fill="{TEAL}"/>'
        f'<path d="M909 253 v-2.5 a2.5 2.5 0 0 1 5 0 v2.5" fill="none" stroke="{TEAL}" '
        'stroke-width="1.5"/>'
    )

    def check(x1: float, x2: float, start: float) -> str:
        line = (
            f'<path d="M{x1:g} 376 L{x2:g} 434" stroke="{GREEN}" stroke-width="1.5" '
            'stroke-dasharray="4 4" fill="none"/>'
        )
        return tl.part(
            line,
            [
                (start, {"o": 0}),
                (start + 0.4, {"o": 1}),
                (41.4, {"o": 1}),
                (41.9, {"o": 0}),
            ],
        )

    body = "".join(
        [
            tl.show(f'<path d="M900 320 H1020" stroke="{BORDER}" stroke-width="2"/>', 0, 34.6),
            tl.show(lanes, 34.2),
            tl.show(tunnel, 42.2, fade=1.0),
            a_under,
            b_under,
            *flights,
            a_over,
            b_over,
            # each copy is checked against the name of the peer that signed it
            check(1078, 870, 38.2),
            check(842, 1050, 39.1),
            tl.part(
                text(960, 452, "check", 13, GREEN),
                [
                    (38.2, {"o": 0}),
                    (38.6, {"o": 1}),
                    (41.4, {"o": 1}),
                    (41.9, {"o": 0}),
                ],
            ),
        ]
    )
    return tl.part(body, [(48.2, {"o": 1}), (49.0, {"o": 0})])


def right(tl: Timeline) -> str:
    """The right half, scene after scene: two peers, then a host between
    them, then a model with a tool on each side."""
    body = (
        pair(tl)
        + hosted(tl)
        + work(tl)
        + text(960, 66, "FastATP symmetric peers", 26, TEXT, SANS, 600)
    )
    # the right half waits, dimmed, while the left logs in
    dim: list[Stop] = [(4.0, {"o": 1}), (4.6, {"o": 0.35}), (20.0, {"o": 0.35}), (21.0, {"o": 1})]
    return tl.part(body, dim)


LEFT_CAPTIONS = [
    (0.4, 4.0, "One side holds the data. The other has to ask for it."),
    (4.3, 9.0, "To log in, a secret crosses the wire."),
    (9.3, 13.0, "The user's secret is exchanged for a secret token."),
    (13.3, 20.0, "Every create, read, update and delete crosses with the secret token."),
    (20.3, 82.0, "Still sending the token, every time."),
    (82.3, None, "Remote CRUD: a secret crosses the wire, every time."),
]
RIGHT_CAPTIONS = [
    (0.4, 4.0, "Two peers. Each one holds its own data."),
    (
        20.6,
        27.0,
        "A peer pulls CRUD apart. Read faces out. Create, update, and delete stay inside.",
    ),
    (
        27.3,
        34.0,
        "Every create, update, and delete is signed by a key that never leaves, "
        "and then stored as a local record.",
    ),
    (34.3, 42.0, "Only signed records cross, both ways. Each peer keeps a copy it can check."),
    (42.3, 48.0, "Private? The same records, through a tunnel. Still no secret on the wire."),
    (
        48.6,
        56.0,
        "Every peer needs its own signing key, but not every peer needs its own domain.",
    ),
    (
        56.3,
        64.0,
        "Alice and Bob sign their own records. The host checks each one before hosting "
        "it and never holds their keys.",
    ),
    (
        64.3,
        73.0,
        "This is a conversation, each reply is a signed record stored locally and hosted "
        "by the app.",
    ),
    (
        73.3,
        82.0,
        "Peers can be models, tools, and workloads. Requests and results are still "
        "locally signed records and reads.",
    ),
    (82.3, None, "Local CUD: only reads cross. The key never moves."),
]
ALT = (
    "Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a "
    "server to log in, gets a token back, and then sends that token with every create, "
    "read, update and delete. FastATP symmetric peers: each peer keeps create, update "
    "and delete inside, signs every change with a key that never leaves it, and lets "
    "only signed records cross, both ways, which the other peer checks against its name. "
    "Then a host sits between two peers: each signs its own records, and the host checks "
    "and serves them under names on its own domain without ever holding their keys. The "
    "same picture is a conversation, and then a workload: a model writes one request as a "
    "signed record, and a tool on each side answers with a signed record of its own."
)


def build() -> str:
    tl = Timeline()
    # once the eye belongs on the right, the left half goes grey and dim,
    # and it comes back for the closing lines
    veil: list[Stop] = [(20.0, {"o": 0}), (21.0, {"o": 1}), (82.0, {"o": 1}), (83.0, {"o": 0})]
    grey = "".join(
        f"{100 * second / LENGTH:.3f}%{{filter:grayscale({amount:g})}}"
        for second, amount in ((0, 0), *((t, stop["o"]) for t, stop in veil), (LENGTH, 0))
    )
    tl.rules.append(f"@keyframes grey{{{grey}}}.grey{{animation-name:grey}}")
    scene = (
        '<g class="grey">'
        + left(tl)
        + "".join(caption(tl, 320, words, a, b) for a, b, words in LEFT_CAPTIONS)
        + "</g>"
        + tl.part(
            f'<rect x="2" y="2" width="637" height="716" fill="{FRAME}" fill-opacity="0.55"/>',
            veil,
        )
        + right(tl)
        + "".join(caption(tl, 960, words, a, b) for a, b, words in RIGHT_CAPTIONS)
    )
    # the whole scene fades out and back in where the loop joins
    scene = tl.part(
        scene, [(0, {"o": 0}), (0.8, {"o": 1}), (LENGTH - 0.8, {"o": 1}), (LENGTH, {"o": 0})]
    )
    style = (
        f"[class]{{animation-duration:{LENGTH:g}s;animation-iteration-count:infinite;"
        "animation-timing-function:ease-in-out;animation-fill-mode:both}"
        # with motion reduced, hold the last frame
        "@media (prefers-reduced-motion:reduce){[class]{animation-play-state:paused;"
        f"animation-delay:-{LENGTH - 2:g}s}}}}" + "".join(tl.rules)
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 720" role="img" '
        f'aria-label="{escape(ALT)}">'
        "<!-- written by website/video/crud_flipped.py; do not edit -->"
        f"<title>{escape(ALT)}</title><style>{style}</style>"
        f'<rect width="1280" height="720" fill="{FRAME}"/>'
        f'<rect x="1" y="1" width="1278" height="718" fill="none" stroke="{BORDER}" '
        'stroke-width="2"/>'
        f'<path d="M640 104 V560" stroke="{BORDER}" stroke-width="2"/>'
        f"{scene}</svg>\n"
    )


def main(argv: list[str]) -> int:
    svg = build()
    if "--check" in argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != svg:
            print(f"{OUT} is out of date: run python website/video/crud_flipped.py")
            return 1
        return 0
    OUT.write_text(svg, encoding="utf-8")
    print(OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
