"""The conductor: plays a tutorial's score across the lab, and shows it on one page.

python conductor.py   (the page is http://localhost:8080, through the published port)

Backstage infrastructure, not part of the tutorial it plays. The conductor is
a peer, did:web:conductor.stage, on the stage network only. It reads the
score (manifest.json, built from the tutorial's markdown) and, one step at a
time, signs a cue into its own repo addressed to the player that should
perform it. Then it waits: it follows every player's repo, verifying each
commit, and moves on when that player's result for the cue arrives. It is a
loop over a list of tasks that waits for signed answers, the same shape as
an agent asking a tool.

Everything the players publish is turned into the events the page draws.
The browser is not a peer; it only watches what the conductor verified.
"""

import asyncio
import collections
import contextlib
import json
import math
import os
import re
import time
from pathlib import Path

import httpx
import uvicorn
from backstage import Control, Cue, File, Image, Show, follow, mentions
from dids import resolver
from starlette.applications import Starlette
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect

from fastatp import DIDServer, Identity, WebResolver, build_did_document, dagcbor, datamodel
from fastatp.cid import CID
from fastatp.tid import generate_tid

SCORE = os.environ.get("SCORE", "SIGNED_NOTE")
with open(f"{SCORE}.json", encoding="utf-8") as f:
    score = json.load(f)
steps = score["steps"]

# --- the conductor's own peer -------------------------------------------------
# Made like peer.py's identity, in state/backstage/conductor.stage on your
# computer: it survives a restart, so every past show stays verifiable, and
# goes with `./lab.sh clean`. Each boot starts a new show in the same repo.
host = "conductor.stage"
did = f"did:web:{host}"
SHOW = generate_tid()
BOOT_MS = int(time.time() * 1000)


async def own_peer() -> None:
    """Bootstrapping is awaited, so the conductor's peer is made here, in
    main(), and left in these globals for everything below."""
    global identity, server, twin_slug, document
    identity = await Identity.bootstrap(domain=host, state_dir=Path("/srv/backstage"))
    server = identity.create_server(resolver=resolver())
    twin_slug = identity.chain.twin_did.rsplit(":", 1)[-1]
    document = build_did_document(
        did=did,
        signing_key=identity.signer.public_key,
        also_known_as=[identity.chain.twin_did],
        pds_endpoint=f"http://{host}",
    )


async def did_resolver(slug: str):
    if slug == "":
        return document
    return identity.twin_document() if slug == twin_slug else None


async def chain_resolver(slug: str):
    return identity.chain.to_json() if slug == twin_slug else None


def player(machine: str) -> str:
    return f"did:web:{machine}.stage%3A1337"


def member(machine: str) -> str:
    """A machine's own DID, the one the guide's records name."""
    return f"did:web:{machine}.lan"


class _OverStage(httpx.AsyncHTTPTransport):
    """The conductor is not on the LAN, so it fetches a machine's DID document
    from the same peer over the stage wire: alice.lan is asked as alice.stage.
    The document, and the key that verifies alice's repo, are the same; the
    LAN carries only the guide's own traffic."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host.endswith(".lan"):
            host = host.removesuffix(".lan") + ".stage"
        request.url = request.url.copy_with(scheme="http", host=host)
        return await super().handle_async_request(request)


def over_stage() -> WebResolver:
    return WebResolver(client=httpx.AsyncClient(transport=_OverStage()))


async def write(record) -> str:
    rkey = generate_tid()
    await sign(record.nsid, rkey, record)
    return f"{record.nsid}/{rkey}"


def shown(value):
    """A record as the page lists it: a long string (a lab file's whole text) cut short."""
    if isinstance(value, str):
        return value if len(value) <= 200 else value[:200] + "…"
    if isinstance(value, dict):
        return {k: shown(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shown(v) for v in value]
    return value


def cid_of(record: dict) -> str:
    """A verified record's CID, from its bytes, as its repo has it."""
    return CID.for_dag_cbor(dagcbor.encode(datamodel.from_json(record))).encode()


async def sign(collection: str, rkey: str, record) -> None:
    """Every write into the conductor's repo goes through here, so the page
    shows the repo growing record by record: cues, presses, the guide's own
    records, all of it, each the moment it is signed."""
    if await server.put_record(collection, rkey, record) is None:
        return  # the same record again: nothing new was signed
    value = server.repo.get_record(collection, rkey)
    await tell(
        {
            "type": "signed",
            "t": time.time(),
            "path": f"{collection}/{rkey}",
            "cid": cid_of(value),
            "value": shown(value),
            "rev": server.repo.rev,
            "count": server.repo.record_count(),
        }
    )


# --- the show ---------------------------------------------------------------

events: list[dict] = []  # everything the page has been told, so a tab opened late sees it all
# ...except the streams the page keeps only the newest of: the packets on the
# wire and the requests a browser sent an app. A long show puts hundreds of
# thousands of packets on the wire; sent whole, a tab opened late would fetch
# them all and freeze while it threw away all but the last few hundred. The
# lengths are the page's own (`live.svelte.js`, `apply`).
recent: dict[str, collections.deque[dict]] = {
    "wire": collections.deque(maxlen=500),
    "http": collections.deque(maxlen=200),
}
browsers: set[WebSocket] = set()
state = {
    "cursor": -1,
    "mode": "paused",
    "concept": None,
    "speed": 1.0,
    "done": False,
    "until": None,
    "you": None,
}
# until: a chapter's first step the show is hurrying to, through the chapters before it
# you: the viewer's turn the show is waiting on, a step's number
turn: dict = {}  # that turn: what ends it, when it began, and the event that ends it
# The app's requests since the last turn began that did not end it: a viewer
# who does the next step before the show asks has done it, and the next turn
# takes it when it comes.
ahead: list[tuple[str, str, str, int]] = []  # (machine, method, path, status)
env: dict[str, str] = {}  # CH=... captured from a command's output
subs: dict[str, str] = {}  # an rkey printed in the guide -> the one this run produced
cue_step: dict[str, int] = {}  # cue path -> score step
results: dict[int, asyncio.Event] = {}
output: dict[int, list[str]] = {}
seen: set[tuple[str, str]] = set()  # (machine, path) already turned into events
# A machine's own records already told, by path and CID: a checkpoint after a
# reconnect repeats what was told, and only a record whose content changed is new.
seen_member: set[tuple[str, str, str]] = set()
# A commit step's record, by its at:// URI: which step signed it, and which
# members have not answered yet. Kept for the whole show, so an answer that
# lands after its step moved on is still told: a late member still plays.
commits: dict[str, dict] = {}
ANSWER_SECONDS = 10  # how long a commit step waits for its members before it moves on
wake = asyncio.Event()


async def broadcast(message: dict) -> None:
    for ws in list(browsers):
        try:
            await ws.send_text(json.dumps(message))
        except Exception:
            browsers.discard(ws)


latest_view: dict[str, int] = {}  # machine -> where its newest view sits in `events`


async def tell(event: dict) -> None:
    # A view is what a machine sees now, not a history: a tab opened late
    # needs only the newest, so each replaces the one before. A machine whose
    # repos change every second would otherwise fill the replay with copies.
    if event["type"] in recent:
        recent[event["type"]].append(event)
    elif event["type"] == "view" and event["machine"] in latest_view:
        events[latest_view[event["machine"]]] = event
    else:
        if event["type"] == "view":
            latest_view[event["machine"]] = len(events)
        events.append(event)
    await broadcast({"type": "event", "event": event})


def replay() -> list[dict]:
    """What a tab opened late is told: the history, then each stream's newest."""
    return [*events, *(event for kept in recent.values() for event in kept)]


async def status() -> None:
    await broadcast({"type": "status", **state})


def listener(machine: str):
    """What to do with each verified record from one player's repo."""

    async def on_record(path: str, record: dict) -> None:
        kind = record.get("$type")
        now = time.time()
        if kind == "com.fastatp.demo.view":  # updated in place, so never deduplicated
            await tell(
                {
                    "type": "view",
                    "machine": machine,
                    "t": now,
                    "identity": record["identity"],
                    "repo": record["repo"] or None,
                    "wg": record["wg"],
                    "private": record.get("private") or [],
                }
            )
            return
        if (machine, path) in seen:
            return  # a checkpoint after a reconnect repeats what we already told
        seen.add((machine, path))
        if kind == "com.fastatp.demo.packets":
            for p in (p for p in record["packets"] if p["at_ms"] >= BOOT_MS):  # this show's only
                await tell(
                    {"type": "wire", "machine": machine, "t": now, **p, "at": p["at_ms"] / 1000}
                )
            return
        step = cue_step.get(record.get("cue", "").split("/", 3)[-1])
        if step is None:
            return
        if kind == "com.fastatp.demo.output":
            for line in record["lines"]:
                output.setdefault(step, []).append(line)
                await tell(
                    {"type": "out", "machine": machine, "t": now, "step": step, "line": line}
                )
        elif kind == "com.fastatp.demo.result":
            if (
                steps[step]["kind"] != "stop"
            ):  # a stop answers for commands that already ended on screen
                await tell(
                    {
                        "type": "proc",
                        "machine": machine,
                        "t": now,
                        "step": step,
                        "state": "exit",
                        "code": record["code"],
                    }
                )
            results.setdefault(step, asyncio.Event()).set()

    return on_record


def member_listener(machine: str):
    """What to do with each verified record from one machine's own repo."""

    async def on_record(path: str, record: dict) -> None:
        cid = cid_of(record)
        if (machine, path, cid) in seen_member:
            return
        seen_member.add((machine, path, cid))
        # every record in its own repo, the moment it is verified: the page
        # shows it before the machine's once-a-second view catches up
        await tell(
            {
                "type": "record",
                "machine": machine,
                "t": time.time(),
                "path": path,
                "cid": cid,
                "value": shown(record),
            }
        )
        # a snapshot: a commit step can add an entry while this one is telling the page
        for uri, entry in list(commits.items()):
            if machine in entry["waiting"] and mentions(record, uri):
                entry["waiting"].discard(machine)
                held = record.get("duration_ms")
                if isinstance(held, int) and held > 0:  # it says how long it sounds
                    entry["ends"] = max(entry["ends"], time.time() + held / 1000)
                await tell(
                    {
                        "type": "answer",
                        "machine": machine,
                        "t": time.time(),
                        "step": entry["step"],
                        "commit": uri,  # the record it answers
                        "uri": f"at://{member(machine)}/{path}",
                        "record": record,
                    }
                )
                if not entry["waiting"] - entry["silent"]:
                    entry["answered"].set()

    return on_record


def first_json(lines: list[str]) -> dict:
    m = re.search(r"\{.*\}", "\n".join(lines), re.S)
    try:
        return json.loads(m.group(0)) if m else {}
    except ValueError:
        return {}


async def cue(step: dict, command: str = "", record: str = "") -> int:
    """Sign a cue into the conductor's repo; the player sees it on the firehose.

    The cue carries the whole step (its words, its targets, the code on show),
    so the repo alone replays the show."""
    path = await write(
        Cue.for_step(
            step,
            show=SHOW,
            to=player(step["machine"]) if "machine" in step else "",
            command=command,
            env=env,
            record=record,
        )
    )
    cue_step[path] = step["id"]
    return step["id"]


# What one press of Next shows. Headings, layout changes and timed waits are
# not steps a viewer looks at: the director runs through them to the next of
# these. A key concept waits for Got it, and Got it is also Next: the step
# the concept set up follows without another press. Play (auto) paces
# everything by the speed instead.
VISIBLE = ("run", "restart", "stop", "commit", "say", "concept", "chapter", "ask", "you")
# A viewer's turn is a press too: what they do in the app moves the show on.
PAUSES = tuple(k for k in VISIBLE if k not in ("concept", "you"))


async def perform(step: dict) -> None:
    kind = step["kind"]
    auto = state["mode"] == "playing"
    hurrying = state["until"] is not None  # catching up to a chosen chapter: no pauses at all
    pace = 0 if hurrying or not auto else 1 / state["speed"]  # stepping: the viewer sets the pace
    if step.get("setup"):
        pace = 0  # where an earlier guide left the machines: run on the way, not shown
    if kind in ("run", "restart", "stop"):
        command = step.get("cmd", "")
        for literal, value in subs.items():  # an rkey the guide printed, swapped for this run's
            command = command.replace(literal, value)
        done = results.setdefault(step["id"], asyncio.Event())
        await cue(step, command)
        if kind != "stop":
            await tell(
                {
                    "type": "proc",
                    "machine": step["machine"],
                    "t": time.time(),
                    "step": step["id"],
                    "state": "start",
                    "display": step["display"],
                    "bg": step.get("bg", False),
                }
            )
        if kind == "run" and step["bg"]:
            # Left running, like a second terminal: move on once it has had
            # its say, or as soon as it gives up on its own.
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(done.wait(), timeout=6)
            return
        await done.wait()  # the player's signed answer, verified, is the only way past this line
        if kind == "run":
            lines = output.get(step["id"], [])
            if "capture" in step:
                env[step["capture"]] = "\n".join(lines).strip()
            for save in step.get("save", []):
                uri = first_json(lines).get("uri", "")
                if save["field"] == "rkey" and uri:
                    subs[save["literal"]] = uri.rsplit("/", 1)[-1]
            await asyncio.sleep(1.2 * pace)
        return
    if kind == "commit":
        await commit(step, pace)
        return
    if kind == "you":
        await your_turn(step)
        return
    await cue(step)  # the rest of the score is in the repo too: the show is a record
    if kind == "heading":
        await asyncio.sleep(1.5 * pace)
    elif kind in ("say", "ask"):
        await asyncio.sleep(
            min(max(len(step["text"].split()) / 4, 3), 14) * pace
        )  # about reading speed
    elif kind == "concept" and not hurrying:
        state["concept"] = step["id"]
        await status()
        while state["concept"] is not None:
            wake.clear()
            await wake.wait()
    elif kind == "wait":
        await asyncio.sleep(step["seconds"])


async def your_turn(step: dict) -> None:
    """The viewer's turn: they do something in the app, and the show waits for it.

    Nobody reports what they did. The app's request goes through the relay,
    the same as every byte between the page and the app's machine, and the
    request the step names, answered as it says, is the sign it is done. A
    log-in writes no record, so the request is the one sign every turn
    gives, and one made since the last turn began, ahead of the show, counts.
    Skip moves on without it."""
    await cue(step)
    turn.clear()
    turn.update(step=step["id"], until=step["until"], done=asyncio.Event(), saw="")
    for request in ahead:
        if ends_turn(*request):
            turn["saw"] = "{1} {2} {3}, done ahead of the show".format(*request)
            turn["done"].set()
            break
    ahead.clear()
    state["you"] = step["id"]
    await status()
    await turn["done"].wait()
    await tell({"type": "you", "t": time.time(), "step": step["id"], "saw": turn["saw"]})
    state["you"] = None
    turn.clear()
    await status()


async def heard(machine: str, host: str, method: str, path: str, query: dict, code: int) -> None:
    """A request the page made of an app, through the relay: told, and maybe the turn's end.

    host is the name the browser used for this computer: the page tells its
    two devices apart by it (localhost or 127.0.0.1)."""
    await tell(
        {
            "type": "http",
            "machine": machine,
            "host": host,
            "t": time.time(),
            "method": method,
            "path": path,
            "query": query,  # what crossed: no password, no token, nothing to steal
            "status": code,
        }
    )
    if turn and not turn["done"].is_set() and ends_turn(machine, method, path, code):
        turn["saw"] = f"{method} {path} {code}"
        turn["done"].set()
    else:
        ahead.append((machine, method, path, code))


def ends_turn(machine: str, method: str, path: str, code: int) -> bool:
    """Whether this request, answered so, is the one the turn waits for."""
    until = turn.get("until")
    return bool(
        until
        and machine == (score.get("app") or {}).get("machine")
        and method == until["method"]
        and path.startswith(until["path"])
        and (code == until["status"] if until["status"] else 200 <= code < 300)
    )


async def commit(step: dict, pace: float) -> None:
    """Sign the guide's record into this repo, then wait for the members' answers.

    Nothing is sent to a member. Each one follows this repo, reads the record
    with its own model, and answers, if it chooses to, with a record in its
    own repo that names this one's URI. The conductor follows their repos and
    waits for those answers: the same shape as waiting for a player's result.

    A sequence is conducted, not scheduled. The conductor signs one record,
    waits until the members it names have answered and their sound has gone
    to the page, waits out how long they said it lasts, and only then signs
    the next. Nothing is written ahead, so a late answer delays everything
    after it, as a late player holds up a real orchestra."""
    sequence = "records" in step
    records = step["records"] if sequence else [step["record"]]
    for n, record in enumerate(records, 1):
        # in a sequence, each record waits for the members it names
        names = (
            [m for m in step["machines"] if mentions(record, member(m))]
            if sequence
            else step["machines"]
        )
        entry = await commit_one(step, record, names, n, len(records))
        if sequence:
            await asyncio.sleep(max(0.0, entry["ends"] - time.time()))
    await asyncio.sleep(1.2 * pace)


async def commit_one(step: dict, record: dict, names: list[str], n: int, of: int) -> dict:
    """One record, signed, and the wait for its answers."""
    rkey = step.get("rkey") or generate_tid()  # a fixed key is updated in place
    uri = f"at://{did}/{record['$type']}/{rkey}"
    entry = commits[uri] = {
        "step": step["id"],
        "waiting": set(names),
        "silent": set(step.get("silent", [])) & set(names),  # meant not to answer
        "answered": asyncio.Event(),
        "ends": 0.0,  # when the longest sound an answer reported is over
    }
    await sign(record["$type"], rkey, record)
    await cue(step, record=uri)
    await tell(
        {
            "type": "commit",
            "t": time.time(),
            "step": step["id"],
            "uri": uri,
            "machines": names,
            "record": record,
            "index": n,
            "of": of,
        }
    )
    if entry["silent"] >= entry["waiting"]:
        entry["answered"].set()  # nobody is meant to answer: only the grace below
    with contextlib.suppress(asyncio.TimeoutError):
        await asyncio.wait_for(entry["answered"].wait(), timeout=ANSWER_SECONDS)
    if entry["silent"]:
        await asyncio.sleep(3)  # long enough for a member meant to be silent to show it is not
    await tell(
        {
            "type": "commit-end",
            "t": time.time(),
            "step": step["id"],
            "uri": uri,
            "silent": sorted(entry["waiting"]),
            # of the members this record names, those meant to stay silent
            "meant": sorted(entry["silent"]),
            "index": n,
            "of": of,
        }
    )
    return entry


async def director() -> None:
    while True:
        if state["mode"] == "paused" or state["done"]:
            wake.clear()
            await wake.wait()
            continue
        state["cursor"] += 1
        if state["cursor"] >= len(steps):
            state["done"], state["mode"] = True, "paused"
            await status()
            continue
        if state["until"] is not None and state["cursor"] >= state["until"]:
            state["until"], state["mode"] = None, "step"  # arrived: this press opens the chapter
        await status()
        step = steps[state["cursor"]]
        await perform(step)
        if state["mode"] == "step" and (
            (step["kind"] in PAUSES and not step.get("setup")) or state["cursor"] + 1 >= len(steps)
        ):
            state["mode"] = "paused"  # one visible step per press of Next
            await status()


def jump(number: str) -> None:
    """Open a chapter, when nothing is running.

    A chapter builds on the ones before it, so choosing one the show has not
    reached plays everything up to it first, as fast as the machines go and
    with no stops, then opens it. Choosing one already passed starts it again
    from its first step, on the machines as they are: every step really ran.
    Steps performed again forget their earlier answers."""
    if state["mode"] != "paused" or state["concept"] is not None:
        return
    start = next((c["start"] for c in score["chapters"] if str(c["number"]) == number), None)
    if start is None:
        return
    if start > state["cursor"] + 1:
        state.update(until=start, mode="playing", done=False)  # hurry there, then open it
        return
    for sid in [k for k in results if k >= start]:
        results.pop(sid)
        output.pop(sid, None)
    # This press opens the chapter. A catch-up that was paused part way is
    # over: left set, `until` would hurry this chapter past its key concepts.
    state.update(cursor=start - 1, done=False, mode="step", until=None)


# --- the page -----------------------------------------------------------------


def speed_from(value: object) -> float | None:
    """A speed the director can divide by, or None for anything else.

    The pace of the show is 1 / speed, so zero, a negative number, or text
    that is not a number would stop the director for every viewer."""
    try:
        speed = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return min(max(speed, 0.25), 16.0) if math.isfinite(speed) and speed > 0 else None


async def browser(ws: WebSocket) -> None:
    await ws.accept()
    browsers.add(ws)
    await ws.send_text(
        json.dumps({"type": "hello", "did": did, "manifest": score, "events": replay(), **state})
    )
    try:
        while True:
            msg = json.loads(await ws.receive_text())
            if msg["type"] not in ("play", "pause", "step", "gotit", "speed", "chapter", "skip"):
                continue
            if msg["type"] == "skip" and not turn:
                continue  # nothing to skip: not signed
            if msg["type"] == "speed" and (speed := speed_from(msg.get("value"))) is None:
                continue  # not a speed: nothing is signed and nothing changes
            await write(
                Control(action=msg["type"], value=str(msg.get("value", "")))
            )  # every press is signed too
            if msg["type"] in ("play", "pause", "step"):
                state["mode"] = {"play": "playing", "pause": "paused", "step": "step"}[msg["type"]]
            elif msg["type"] == "gotit":
                state["concept"] = None
            elif msg["type"] == "skip":
                # the turn may have ended while the press was being signed
                if turn and not turn["done"].is_set():
                    turn["saw"] = "skipped"
                    turn["done"].set()
            elif msg["type"] == "speed":
                state["speed"] = speed
            elif msg["type"] == "chapter":
                jump(str(msg["value"]))
            wake.set()
            await status()
    except WebSocketDisconnect:
        browsers.discard(ws)


@contextlib.asynccontextmanager
async def lifespan(app):
    # what the repo held before this show, from every earlier boot: the page counts them
    await tell({"type": "repo", "t": time.time(), "count": server.repo.record_count()})
    # before any cue: "this is the show now"
    await sign(Show.nsid, "self", Show(id=SHOW, score=SCORE))
    for name, lab_file in score.get("files", {}).items():  # the code a cue can put on show
        await sign(File.nsid, name, File(show=SHOW, name=name, **lab_file))
    for name, image in score.get("images", {}).items():  # the pictures, as blobs beside the repo
        data = Path(name).read_bytes()
        blob = server.repo.add_blob(data, "image/svg+xml" if name.endswith(".svg") else "image/png")
        await sign(
            Image.nsid,
            name.replace("/", "-"),
            Image(show=SHOW, name=name, alt=image["alt"], image=blob),
        )
        image["cid"] = blob.ref.ref  # the page fetches it from this repo with getBlob
    tasks = [asyncio.create_task(director())]
    if any(step["kind"] == "commit" for step in steps):
        # a score that commits records for the machines follows their own
        # repos too, where their answers land
        for machine in score["machines"]:
            tasks.append(
                asyncio.create_task(
                    follow(
                        member(machine), f"{machine}.stage", member_listener(machine), over_stage
                    )
                )
            )
    for machine in score["machines"]:
        tasks.append(
            asyncio.create_task(follow(player(machine), f"{machine}.stage:1337", listener(machine)))
        )
        tasks.append(
            asyncio.create_task(
                tell({"type": "stage", "machine": machine, "state": "up", "t": time.time()})
            )
        )
    yield
    for task in tasks:
        task.cancel()


async def relay(request) -> Response:
    """/<machine>.lan/<path>: a cast machine's own web pages, passed through.

    The browser can't reach the lab's LAN (Docker keeps it inside its own
    network), so the conductor carries the bytes over the stage wire, the way
    a relay at the edge of a private network would. It signs nothing and
    changes nothing: what a machine serves is what the browser gets, and
    anything a browser signs is checked by the machine it reaches. A real app
    is served directly; this is the show's plumbing, not the app's."""
    name = request.path_params["machine"]
    if name not in score["machines"]:
        return Response("not in this show's cast", status_code=404)
    forward = {k: v for k, v in request.headers.items() if k.lower() in ("content-type", "accept")}
    body = await request.body()
    async with httpx.AsyncClient(timeout=30) as http:
        for _ in range(20):  # a machine that is still starting gets a few seconds
            try:
                answer = await http.request(
                    request.method,
                    f"http://{name}.stage/{request.path_params['path']}",
                    params=request.query_params,
                    content=body,
                    headers=forward,
                )
                break
            except httpx.ConnectError:
                await asyncio.sleep(0.5)
        else:
            return Response(f"{name} is not answering yet; reload in a moment", status_code=502)
    kind = answer.headers.get("content-type", "")
    if not any(
        k in kind for k in ("html", "javascript", "wasm", "css")
    ):  # not the page's own files
        await heard(
            name,
            request.url.hostname or "",
            request.method,
            "/" + request.path_params["path"],
            dict(request.query_params),
            answer.status_code,
        )
    return Response(
        answer.content,
        status_code=answer.status_code,
        media_type=answer.headers.get("content-type"),
    )


async def main() -> None:
    await own_peer()
    app = Starlette(
        routes=[
            WebSocketRoute("/ws", browser),
            Route("/{machine}.lan/{path:path}", relay, methods=["GET", "POST"]),
            Route("/manifest.json", lambda r: JSONResponse(score)),
            *server.app.routes,  # the conductor's repo, on the standard sync routes, for the players to follow
            *DIDServer(
                domain=host, resolver=did_resolver, chain_resolver=chain_resolver
            ).app.routes,
            Route("/", lambda r: FileResponse("page/index.html")),
            Mount("/", StaticFiles(directory="page")),
        ],
        lifespan=lifespan,
    )
    await uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=80, log_level="warning")).serve()


if __name__ == "__main__":
    asyncio.run(main())
